package rotate

import (
	"container/heap"
	"context"
	"sync"
	"time"
)

// gateKey identifies a provider-level limit installed by an extract policy
// with scope pool or global (§6.5.5).
type gateKey struct {
	Scope string
	Gate  string
}

// schedulerEntry is one due item. gen is the plan generation: a pop whose
// generation no longer matches the node's plan is stale and ignored.
type schedulerEntry struct {
	due time.Time
	key string
	gen uint64
	job jobKind
}

type schedulerHeap []schedulerEntry

func (h *schedulerHeap) Len() int { return len(*h) }

func (h *schedulerHeap) Less(i, j int) bool { return (*h)[i].due.Before((*h)[j].due) }

func (h *schedulerHeap) Swap(i, j int) { (*h)[i], (*h)[j] = (*h)[j], (*h)[i] }

func (h *schedulerHeap) Push(value any) {
	*h = append(*h, value.(schedulerEntry))
}

func (h *schedulerHeap) Pop() any {
	old := *h
	last := old[len(old)-1]
	*h = old[:len(old)-1]
	return last
}

// scheduler owns the min-heap and exactly one timer. Transitions run on the
// engine under its pool mutex; the scheduler never holds its own lock while
// calling the engine (lock order is engine.mu then scheduler.mu).
type scheduler struct {
	engine *Engine
	wake   chan struct{}

	mu   sync.Mutex
	heap schedulerHeap
}

func newScheduler(engine *Engine) *scheduler {
	return &scheduler{engine: engine, wake: make(chan struct{}, 1)}
}

// notify wakes the loop; signals coalesce so a burst of plans arms one timer.
func (s *scheduler) notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// push adds an entry and notifies. It is safe under the engine mutex.
func (s *scheduler) push(entry schedulerEntry) {
	s.mu.Lock()
	heap.Push(&s.heap, entry)
	s.mu.Unlock()
	s.notify()
}

func (s *scheduler) peek() (schedulerEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.heap) == 0 {
		return schedulerEntry{}, false
	}
	return s.heap[0], true
}

// popIfHead removes the entry when it is still the heap head. A concurrent
// earlier insertion wins and the stale candidate is left for the next loop.
func (s *scheduler) popIfHead(candidate schedulerEntry) (schedulerEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.heap) == 0 || s.heap[0] != candidate {
		return schedulerEntry{}, false
	}
	return heap.Pop(&s.heap).(schedulerEntry), true
}

// run is the single scheduler goroutine: wait on the earliest due entry with
// one timer, never poll.
func (s *scheduler) run(ctx context.Context) {
	for {
		entry, ok := s.peek()
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-s.wake:
				continue
			}
		}
		delay := entry.due.Sub(s.engine.clock.Now())
		if delay <= 0 {
			if due, popped := s.popIfHead(entry); popped {
				s.engine.processDue(due)
			}
			continue
		}
		timer := s.engine.clock.NewTimer(delay)
		// Re-read the clock: a jump between the delay read above and the timer
		// creation arms the timer from a later instant than the delay was
		// measured at. When that jump has already reached the deadline, the
		// armed timer can only fire late, so drop it and let the loop process
		// the entry as due instead of waiting out the stale deadline.
		if !s.engine.clock.Now().Before(entry.due) {
			timer.Stop()
			continue
		}
		select {
		case <-timer.C():
			timer.Stop()
			if due, popped := s.popIfHead(entry); popped {
				s.engine.processDue(due)
			}
		case <-s.wake:
			timer.Stop()
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
}

// --- engine hooks --------------------------------------------------------

// enqueueLocked adds a scheduler entry. The caller holds e.mu.
func (e *Engine) enqueueLocked(entry schedulerEntry) {
	e.scheduler.push(entry)
}

// processDue applies one due scheduler entry. The generation check makes a
// superseded entry a no-op; the node state check makes a removed/re-acquired
// node a no-op too.
func (e *Engine) processDue(entry schedulerEntry) {
	e.mu.Lock()
	defer e.mu.Unlock()
	index, ok := e.indexByKey[entry.key]
	if !ok || index >= len(e.states) {
		return
	}
	state := &e.states[index]
	if state.status != nodeCooling || state.planGen != entry.gen {
		return
	}
	now := e.clock.Now()
	switch {
	case entry.job != jobNone:
		e.enqueueJobLocked(state, entry.key, state.plan)
	case state.plan.Policy != nil && state.plan.Policy.Kind == PolicyChain:
		e.advanceChainLocked(state, entry.key, now)
	default:
		e.returnNodeLocked(state, entry.key)
	}
}

// advanceChainLocked starts the chain's next step; a chain whose last step is
// satisfied returns the node. The caller holds e.mu.
func (e *Engine) advanceChainLocked(state *nodeState, key string, now time.Time) {
	chain := state.plan.Policy
	step := state.plan.Step + 1
	if step >= len(chain.Steps) {
		e.returnNodeLocked(state, key)
		return
	}
	stepPolicy := chain.Steps[step]
	plan := ReturnPlan{Policy: chain, StepPolicy: stepPolicy, Step: step, Action: ReturnCool}
	switch stepPolicy.Kind {
	case PolicyFixed:
		plan.Due = stepPolicy.fixedDue(now, stepPolicy.random)
	case PolicyProbe:
		plan.Due = now.Add(stepPolicy.InitialDelay)
		plan.Job = jobProbe
		plan.RunNow = stepPolicy.InitialDelay <= 0
	case PolicyExtract:
		plan.Job = jobExtract
		plan.RunNow = true
	case PolicyCycle, PolicyChain:
		e.chainFailLocked(state, key, chain, "invalid_chain_step", now)
		return
	}
	e.installPlanLocked(state, key, plan)
}

// Run starts the scheduler goroutine, the debounced state-file writer and the
// probe/extract workers, and blocks until ctx is done. On cancellation the
// state file is flushed once and every worker returns; Run then returns.
func (e *Engine) Run(ctx context.Context) {
	var workers sync.WaitGroup
	workers.Go(func() {
		e.scheduler.run(ctx)
	})
	if e.stateFile != nil {
		workers.Go(func() {
			e.stateFile.run(ctx)
		})
	}
	if e.probeJobs != nil {
		for range e.cfg.ProbeMaxParallel {
			workers.Go(func() {
				(&probeWorker{engine: e}).run(ctx)
			})
		}
	}
	<-ctx.Done()
	workers.Wait()
}

// waitUntil blocks until the clock reaches when, the context ends, or the
// timer fires. It returns the context error when the wait was cancelled.
func (e *Engine) waitUntil(ctx context.Context, when time.Time) error {
	delay := when.Sub(e.clock.Now())
	if delay <= 0 {
		return nil
	}
	timer := e.clock.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C():
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// exhaustionBudget caps exhaustion_wait by acquire_timeout (§6.5.7): a request
// never waits longer than the slot-acquire budget.
func (e *Engine) exhaustionBudget() time.Duration {
	if e.cfg.AcquireTimeout > 0 && e.cfg.AcquireTimeout < e.cfg.ExhaustionWait {
		return e.cfg.AcquireTimeout
	}
	return e.cfg.ExhaustionWait
}
