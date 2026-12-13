package rotate

import (
	"errors"
	"fmt"
	"time"

	"assay/internal/config"
)

// PolicyKind is the closed §6.5.2 return-policy set.
type PolicyKind string

// The five policy kinds.
const (
	PolicyCycle   PolicyKind = "cycle"
	PolicyFixed   PolicyKind = "fixed"
	PolicyProbe   PolicyKind = "probe"
	PolicyExtract PolicyKind = "extract"
	PolicyChain   PolicyKind = "chain"
)

// ReturnAction is what applying a plan does to the node.
type ReturnAction uint8

const (
	// ReturnCool parks the node until policy satisfaction.
	ReturnCool ReturnAction = iota
	// ReturnEvict drops the node until the next wave re-admits it.
	ReturnEvict
)

// jobKind names the asynchronous work a cooling plan needs.
type jobKind uint8

const (
	jobNone jobKind = iota
	jobProbe
	jobExtract
)

// Policy is one compiled named return policy. Kind-specific knobs are used
// only by their kind; references are resolved once by BuildPlan, so a plan is
// deterministic and allocation-free on the release path.
type Policy struct {
	Name string
	Kind PolicyKind

	Cooldown time.Duration
	Jitter   time.Duration
	Min      time.Duration
	Max      time.Duration

	InitialDelay time.Duration
	Attempts     int
	Backoff      time.Duration
	BackoffMax   time.Duration
	Concurrency  int
	RatePerSec   float64
	OnExhausted  string

	From      string
	OnMissing string
	Extract   *extractSpec
	Request   *ProbeRequest
	Match     *Expr

	Steps       []*Policy
	stepNames   []string
	OnFailure   string
	Fallback    *Policy
	FallbackFor string

	random  Random
	limit   *rateLimiter
	conc    chan struct{}
	hasRate bool
}

// ReturnPlan is the outcome of applying a policy to one release. The zero
// Action is ReturnCool with a zero Due: the built-in cycle semantics.
type ReturnPlan struct {
	Policy       *Policy
	StepPolicy   *Policy
	ReasonPolicy *Policy
	Action       ReturnAction
	Due          time.Time
	Reason       string
	Step         int
	Attempt      int
	Job          jobKind
	RunNow       bool
	GateScope    string
	GateName     string
}

// PlanContext carries the observations a plan may consume.
type PlanContext struct {
	Now          time.Time
	TriggerFacts *Facts
	Probe        *ProbeResult
	Attempt      int
}

// ReturnPlanner is the compiled policy set and the precedence resolver.
type ReturnPlanner struct {
	byName   map[string]*Policy
	triggers map[string]*Policy
	pool     *Policy
	cycle    *Policy
	random   Random
}

// BuildPlan compiles the named policies, resolves every reference and returns
// the precedence resolver. The config validator owns the §11.2 rules; this
// function owns reference integrity and fails loudly instead of falling back.
func BuildPlan(
	policies []config.ReturnPolicyConfig,
	poolReturn string,
	triggerReturns map[string]string,
	random Random,
) (*ReturnPlanner, error) {
	planner := &ReturnPlanner{
		byName:   make(map[string]*Policy, len(policies)),
		triggers: make(map[string]*Policy, len(triggerReturns)),
		cycle:    &Policy{Kind: PolicyCycle},
		random:   random,
	}
	for i := range policies {
		policy, err := planner.compilePolicy(&policies[i])
		if err != nil {
			return nil, err
		}
		if policy.Name == "" {
			return nil, errors.New("rotate: return policy name must not be empty")
		}
		if _, exists := planner.byName[policy.Name]; exists {
			return nil, fmt.Errorf("rotate: return policy %q is declared twice", policy.Name)
		}
		planner.byName[policy.Name] = policy
	}
	for _, policy := range planner.byName {
		if err := planner.resolveReferences(policy); err != nil {
			return nil, err
		}
	}
	if err := planner.resolveDefaults(poolReturn, triggerReturns); err != nil {
		return nil, err
	}
	return planner, nil
}

// resolveDefaults resolves the pool default and every trigger override.
func (p *ReturnPlanner) resolveDefaults(
	poolReturn string, triggerReturns map[string]string,
) error {
	if err := p.resolvePoolDefault(poolReturn); err != nil {
		return err
	}
	return p.resolveTriggerDefaults(triggerReturns)
}

func (p *ReturnPlanner) resolvePoolDefault(poolReturn string) error {
	if poolReturn == "" || poolReturn == string(PolicyCycle) {
		p.pool = p.cycle
		return nil
	}
	p.pool = p.resolveReference(poolReturn)
	if p.pool == nil {
		return fmt.Errorf("rotate: pool return references unknown policy %q", poolReturn)
	}
	if p.pool.Kind == PolicyChain && len(p.pool.Steps) == 0 {
		return fmt.Errorf("rotate: pool return %q is an unresolved chain", poolReturn)
	}
	return nil
}

func (p *ReturnPlanner) resolveTriggerDefaults(triggerReturns map[string]string) error {
	for trigger, name := range triggerReturns {
		policy := p.resolveReference(name)
		if policy == nil {
			return fmt.Errorf(
				"rotate: trigger %q references unknown return policy %q", trigger, name)
		}
		if policy.Kind == PolicyChain && len(policy.Steps) == 0 {
			return fmt.Errorf("rotate: trigger %q references an unresolved chain %q", trigger, name)
		}
		p.triggers[trigger] = policy
	}
	return nil
}

// compilePolicy builds the kind-independent skeleton. References stay
// unresolved until every policy exists.
func (p *ReturnPlanner) compilePolicy(cfg *config.ReturnPolicyConfig) (*Policy, error) {
	kind := PolicyKind(cfg.Kind)
	policy := &Policy{
		Name:         cfg.Name,
		Kind:         kind,
		Cooldown:     cfg.Cooldown.Duration,
		Jitter:       cfg.Jitter.Duration,
		Min:          cfg.Min.Duration,
		Max:          cfg.Max.Duration,
		InitialDelay: cfg.InitialDelay.Duration,
		Attempts:     cfg.Attempts,
		Backoff:      cfg.Backoff.Duration,
		BackoffMax:   cfg.BackoffMax.Duration,
		Concurrency:  cfg.Concurrency,
		RatePerSec:   cfg.RatePerSec,
		OnExhausted:  cfg.OnExhausted,
		From:         cfg.From,
		OnMissing:    cfg.OnMissing,
		OnFailure:    cfg.OnFailure,
		FallbackFor:  cfg.Fallback,
		random:       p.random,
	}
	switch kind {
	case PolicyCycle, PolicyFixed:
		return policy, nil
	case PolicyProbe:
		return p.compileProbe(policy, cfg)
	case PolicyExtract:
		return p.compileExtract(policy, cfg)
	case PolicyChain:
		return p.compileChain(policy, cfg)
	default:
		return nil, fmt.Errorf("rotate: return policy %q has unknown kind %q", cfg.Name, cfg.Kind)
	}
}

func (p *ReturnPlanner) compileProbe(policy *Policy, cfg *config.ReturnPolicyConfig) (*Policy, error) {
	if cfg.Request == nil {
		return nil, fmt.Errorf("rotate: probe policy %q has no request table", cfg.Name)
	}
	request, err := newProbeRequest(cfg.Request)
	if err != nil {
		return nil, fmt.Errorf("rotate: return policy %q: %w", cfg.Name, err)
	}
	policy.Request = request
	if cfg.Match == nil {
		return nil, fmt.Errorf("rotate: probe policy %q has no match expression", cfg.Name)
	}
	match, err := Compile(*cfg.Match)
	if err != nil {
		return nil, fmt.Errorf("rotate: probe policy %q match: %w", cfg.Name, err)
	}
	policy.Match = match
	policy.applyProbeDefaults()
	return policy, nil
}

func (p *ReturnPlanner) compileExtract(policy *Policy, cfg *config.ReturnPolicyConfig) (*Policy, error) {
	if cfg.Extract == nil {
		return nil, fmt.Errorf("rotate: extract policy %q has no extract table", cfg.Name)
	}
	spec, err := buildExtractSpec(cfg.Extract)
	if err != nil {
		return nil, fmt.Errorf("rotate: extract policy %q: %w", cfg.Name, err)
	}
	policy.Extract = spec
	if policy.From == "" {
		policy.From = "trigger"
	}
	request, err := newProbeRequest(cfg.Request)
	if err != nil {
		return nil, fmt.Errorf("rotate: extract policy %q: %w", cfg.Name, err)
	}
	if policy.From == "request" && request == nil {
		return nil, fmt.Errorf("rotate: extract policy %q uses from=\"request\" but has no request table", cfg.Name)
	}
	policy.Request = request
	policy.applyExtractDefaults()
	return policy, nil
}

func (p *ReturnPlanner) compileChain(policy *Policy, cfg *config.ReturnPolicyConfig) (*Policy, error) {
	if len(cfg.Steps) == 0 {
		return nil, fmt.Errorf("rotate: chain %q has no steps", cfg.Name)
	}
	policy.stepNames = append(policy.stepNames, cfg.Steps...)
	return policy, nil
}

// resolveReferences resolves fallbacks and chain references once every policy
// skeleton exists.
func (p *ReturnPlanner) resolveReferences(policy *Policy) error {
	switch policy.Kind {
	case PolicyCycle, PolicyFixed:
		return nil
	case PolicyProbe:
		return nil
	case PolicyExtract:
		return p.resolveExtractFallback(policy)
	case PolicyChain:
		return p.resolveChain(policy)
	default:
		return fmt.Errorf("rotate: return policy %q has unknown kind %q", policy.Name, policy.Kind)
	}
}

func (p *ReturnPlanner) resolveExtractFallback(policy *Policy) error {
	if policy.OnMissing != "fallback" || policy.FallbackFor == "" {
		return nil
	}
	fallback, ok := p.byName[policy.FallbackFor]
	if !ok {
		return fmt.Errorf(
			"rotate: extract policy %q fallback references unknown policy %q",
			policy.Name, policy.FallbackFor)
	}
	if fallback.Kind != PolicyFixed {
		return fmt.Errorf(
			"rotate: extract policy %q fallback must be a fixed policy, got %q (%s)",
			policy.Name, policy.FallbackFor, fallback.Kind)
	}
	policy.Fallback = fallback
	return nil
}

func (p *ReturnPlanner) resolveChain(policy *Policy) error {
	if err := p.resolveChainSteps(policy); err != nil {
		return err
	}
	if err := p.validateChainSteps(policy); err != nil {
		return err
	}
	return p.resolveChainFallback(policy)
}

func (p *ReturnPlanner) resolveChainSteps(policy *Policy) error {
	if len(policy.stepNames) == 0 {
		return fmt.Errorf("rotate: chain %q has no steps", policy.Name)
	}
	policy.Steps = make([]*Policy, 0, len(policy.stepNames))
	for _, name := range policy.stepNames {
		step, ok := p.byName[name]
		if !ok {
			return fmt.Errorf("rotate: chain %q references unknown policy %q", policy.Name, name)
		}
		if step.Kind == PolicyChain {
			return fmt.Errorf(
				"rotate: chain %q step %q is a chain (depth is one)", policy.Name, name)
		}
		policy.Steps = append(policy.Steps, step)
	}
	return nil
}

func (p *ReturnPlanner) validateChainSteps(policy *Policy) error {
	for _, step := range policy.Steps {
		switch step.Kind {
		case PolicyFixed:
		case PolicyProbe:
			step.applyProbeDefaults()
		case PolicyExtract:
			if step.From != "request" {
				return fmt.Errorf(
					"rotate: chain %q step %q must use from=\"request\"", policy.Name, step.Name)
			}
			if step.Request == nil {
				return fmt.Errorf(
					"rotate: chain %q step %q has no request table", policy.Name, step.Name)
			}
			step.applyExtractDefaults()
		case PolicyCycle, PolicyChain:
			return fmt.Errorf(
				"rotate: chain %q step %q has unsupported kind %q", policy.Name, step.Name, step.Kind)
		}
	}
	return nil
}

func (p *ReturnPlanner) resolveChainFallback(policy *Policy) error {
	if policy.OnFailure == "" || policy.OnFailure == "evict" {
		return nil
	}
	fallback, ok := p.byName[policy.OnFailure]
	if !ok {
		return fmt.Errorf(
			"rotate: chain %q on_failure references unknown policy %q", policy.Name, policy.OnFailure)
	}
	if fallback.Kind != PolicyFixed {
		return fmt.Errorf(
			"rotate: chain %q on_failure fallback must be a fixed policy, got %q (%s)",
			policy.Name, policy.OnFailure, fallback.Kind)
	}
	policy.Fallback = fallback
	return nil
}

// resolveReference resolves a pool/trigger reference, reporting nil for an
// empty or missing name (the caller decides whether that is fallback or error).
func (p *ReturnPlanner) resolveReference(name string) *Policy {
	if name == "" || name == string(PolicyCycle) {
		return p.cycle
	}
	return p.byName[name]
}

// For resolves the release precedence: trigger override, then pool, then the
// built-in cycle policy.
func (p *ReturnPlanner) For(trigger string) *Policy {
	if trigger != "" {
		if policy, ok := p.triggers[trigger]; ok {
			return policy
		}
	}
	if p.pool != nil {
		return p.pool
	}
	return p.cycle
}

// ByName returns a compiled policy for persisted-state restoration.
func (p *ReturnPlanner) ByName(name string) *Policy {
	if name == "" {
		return nil
	}
	return p.byName[name]
}

// HasInternal reports whether any policy needs probe/extract capacity.
func (p *ReturnPlanner) HasInternal() bool {
	for _, policy := range p.byName {
		if policy.needsInternal() {
			return true
		}
	}
	return false
}

func (p *Policy) needsInternal() bool {
	switch p.Kind {
	case PolicyProbe, PolicyExtract:
		return true
	case PolicyCycle, PolicyFixed:
		return false
	case PolicyChain:
		for _, step := range p.Steps {
			if step.needsInternal() {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// Plan applies the policy to one release. The zero-value cycle policy keeps
// Task 5's lap semantics.
func (p *Policy) Plan(context PlanContext) ReturnPlan {
	switch p.Kind {
	case PolicyCycle:
		return ReturnPlan{Policy: p, Action: ReturnCool}
	case PolicyFixed:
		return ReturnPlan{Policy: p, Action: ReturnCool, Due: p.fixedDue(context.Now, p.random)}
	case PolicyProbe:
		return ReturnPlan{
			Policy: p, Action: ReturnCool, Due: context.Now.Add(p.InitialDelay),
			Job: jobProbe, RunNow: p.InitialDelay <= 0,
		}
	case PolicyExtract:
		return p.planExtract(context)
	case PolicyChain:
		return p.planChainStart(context)
	default:
		return ReturnPlan{Policy: p, Action: ReturnEvict, Reason: "unknown_policy_kind"}
	}
}

func (p *Policy) planExtract(context PlanContext) ReturnPlan {
	if p.Extract == nil {
		return ReturnPlan{Policy: p, Action: ReturnEvict, Reason: "missing_extract_table"}
	}
	if p.From == "request" && context.Probe == nil {
		return ReturnPlan{
			Policy: p, Action: ReturnCool, Job: jobExtract, RunNow: true,
			Reason: extractReasonAwaiting,
		}
	}
	facts := context.TriggerFacts
	if context.Probe != nil {
		facts = factsFromProbe(context.Probe)
	}
	if facts == nil {
		return p.missingPlan(context.Now, extractReasonMissingValue)
	}
	due, reason, ok := p.Extract.extractDue(facts, context.Now)
	if !ok {
		return p.missingPlan(context.Now, reason)
	}
	plan := ReturnPlan{Policy: p, Action: ReturnCool, Due: due}
	if p.Extract.scope == "pool" || p.Extract.scope == "global" {
		plan.GateScope = p.Extract.scope
		plan.GateName = p.Extract.gate
	}
	return plan
}

func (p *Policy) missingPlan(now time.Time, reason string) ReturnPlan {
	if p.OnMissing == "fallback" && p.Fallback != nil {
		return ReturnPlan{
			Policy:       p.Fallback,
			ReasonPolicy: p,
			Action:       ReturnCool,
			Due:          p.Fallback.fixedDue(now, p.Fallback.random),
			Reason:       reason,
			Attempt:      0,
		}
	}
	return ReturnPlan{Policy: p, ReasonPolicy: p, Action: ReturnEvict, Reason: reason}
}

func (p *Policy) planChainStart(context PlanContext) ReturnPlan {
	if len(p.Steps) == 0 {
		return ReturnPlan{Policy: p, Action: ReturnEvict, Reason: "empty_chain"}
	}
	plan, done := p.chainStep(0, context.Now)
	if done {
		return ReturnPlan{Policy: p, Action: ReturnCool}
	}
	return plan
}

// chainStep builds the plan for one chain step. done reports that every step
// has been satisfied.
func (p *Policy) chainStep(step int, now time.Time) (ReturnPlan, bool) {
	if step >= len(p.Steps) {
		return ReturnPlan{Policy: p, Action: ReturnCool}, true
	}
	policy := p.Steps[step]
	plan := ReturnPlan{Policy: p, StepPolicy: policy, Step: step, Action: ReturnCool}
	switch policy.Kind {
	case PolicyFixed:
		plan.Due = policy.fixedDue(now, policy.random)
	case PolicyProbe:
		plan.Due = now.Add(policy.InitialDelay)
		plan.Job = jobProbe
		plan.RunNow = policy.InitialDelay <= 0
	case PolicyExtract:
		plan.Job = jobExtract
		plan.RunNow = true
	case PolicyCycle, PolicyChain:
		return ReturnPlan{Policy: p, Action: ReturnEvict, Reason: "invalid_chain_step"}, false
	}
	return plan, false
}

// chainFailure builds the on_failure plan for a terminal step failure.
func (p *Policy) chainFailure(now time.Time, reason string) ReturnPlan {
	if p.OnFailure != "" && p.OnFailure != "evict" && p.Fallback != nil {
		return ReturnPlan{
			Policy: p.Fallback, Action: ReturnCool,
			Due: p.Fallback.fixedDue(now, p.Fallback.random), Reason: reason,
		}
	}
	return ReturnPlan{Policy: p, Action: ReturnEvict, Reason: reason}
}

// fixedDue implements due = now + clamp(cooldown ± jitter, min, max).
func (p *Policy) fixedDue(now time.Time, random Random) time.Time {
	due := now.Add(p.Cooldown)
	if p.Jitter > 0 {
		offset := time.Duration((randomFloat(random)*2 - 1) * float64(p.Jitter))
		due = due.Add(offset)
	}
	if p.Min > 0 {
		lower := now.Add(p.Min)
		if due.Before(lower) {
			due = lower
		}
	}
	if p.Max > 0 {
		upper := now.Add(p.Max)
		if due.After(upper) {
			due = upper
		}
	}
	return due
}

// probeBackoff implements exponential backoff with ±20% jitter, capped at
// backoff_max.
func (p *Policy) probeBackoff(attempt int, random Random) time.Duration {
	base := p.Backoff
	if base <= 0 {
		base = time.Second
	}
	shift := attempt - 1
	shift = max(shift, 0)
	shift = min(shift, 20)
	delay := base << shift
	if p.BackoffMax > 0 && delay > p.BackoffMax {
		delay = p.BackoffMax
	}
	factor := 0.8 + randomFloat(random)*0.4
	delay = time.Duration(float64(delay) * factor)
	if p.BackoffMax > 0 && delay > p.BackoffMax {
		delay = p.BackoffMax
	}
	if delay < 0 {
		delay = 0
	}
	return delay
}

// probeAttempts is the effective attempt budget (config requires ≥1).
func (p *Policy) probeAttempts() int {
	if p.Attempts < 1 {
		return 1
	}
	return p.Attempts
}

// exhaustedEvicts reports the on_exhausted branch.
func (p *Policy) exhaustedEvicts() bool {
	return p.OnExhausted != "cool"
}

func randomFloat(random Random) float64 {
	if random == nil {
		return realRandom{}.Float64()
	}
	return random.Float64()
}

func (p *Policy) applyProbeDefaults() {
	if p.Attempts < 1 {
		p.Attempts = 3
	}
	if p.Concurrency < 1 {
		p.Concurrency = 2
	}
	if p.Backoff <= 0 {
		p.Backoff = time.Second
	}
	if p.BackoffMax <= 0 {
		p.BackoffMax = p.Backoff
	}
	if p.OnExhausted == "" {
		p.OnExhausted = "evict"
	}
	p.applyRequestDefaults()
	p.prepareLimiters()
}

func (p *Policy) applyExtractDefaults() {
	if p.Extract.clockSkew <= 0 {
		p.Extract.clockSkew = 5 * time.Second
	}
	if p.Extract.maxClockSkew <= 0 {
		p.Extract.maxClockSkew = 24 * time.Hour
	}
	if p.From == "request" {
		p.applyRequestDefaults()
	}
}

func (p *Policy) applyRequestDefaults() {
	if p.Request == nil {
		return
	}
	p.Request.applyDefaults()
}

func buildExtractSpec(cfg *config.ExtractPolicyConfig) (*extractSpec, error) {
	spec := &extractSpec{
		source:       cfg.Source,
		name:         cfg.Name,
		format:       cfg.Format,
		scope:        cfg.Scope,
		gate:         cfg.Gate,
		min:          cfg.Min.Duration,
		max:          cfg.Max.Duration,
		clockSkew:    cfg.ClockSkew.Duration,
		maxClockSkew: cfg.MaxClockSkew.Duration,
	}
	switch cfg.Source {
	case "header":
		if cfg.Name == "" {
			return nil, errors.New("extract source header requires a name")
		}
	case "body":
		switch {
		case cfg.JSONPath != "":
			path, err := parseJSONPath(cfg.JSONPath)
			if err != nil {
				return nil, err
			}
			spec.jsonPath = path
		case cfg.Regex != "":
			compiled, err := compileExtractRegex(cfg.Regex)
			if err != nil {
				return nil, err
			}
			spec.regex = compiled
		default:
			return nil, errors.New("extract source body requires json_path or regex")
		}
	default:
		return nil, fmt.Errorf("unsupported extract source %q", cfg.Source)
	}
	return spec, nil
}

// --- release-path plan application ---------------------------------------

// planForRelease resolves the precedence and applies the policy to one
// release. The caller holds e.mu.
func (e *Engine) planForRelease(trigger string, facts *Facts) ReturnPlan {
	policy := e.planner.For(trigger)
	return policy.Plan(PlanContext{Now: e.clock.Now(), TriggerFacts: facts})
}

// applyPlanLocked installs a release plan on an in-use node. A node that is no
// longer in use never receives a stale release plan. The caller holds e.mu.
func (e *Engine) applyPlanLocked(key string, plan ReturnPlan) {
	index, ok := e.indexByKey[key]
	if !ok || index >= len(e.states) {
		return
	}
	state := &e.states[index]
	if state.status != nodeInUse {
		return
	}
	e.counters.ReturnsByPolicy.Add(policyLabel(plan.Policy))
	if isExtractFailureReason(plan.Reason) {
		e.recordExtractFailureLocked(key, extractFailurePolicy(plan), plan.Reason)
	}
	e.installPlanLocked(state, key, plan)
}

// recordExtractFailureLocked counts and logs one extraction failure (§6.5.5,
// §6.5.8). It is independent of the resulting action. The caller holds e.mu.
//
// The counter is incremented before the line is written, and e.logf takes no
// lock of its own: it writes straight to e.logOut (os.Stderr unless a sink is
// injected; the log tests inject lockedBuffer, whose mutex guards its own
// writes). The caller's e.mu is the only lock across both statements, held at
// both call sites of this function. A test that reads the counter and the
// sink without e.mu must gate on the LINE and then read the counter — never
// the reverse: a visible line proves the increment already happened, while an
// observed counter does not yet prove the line was written. Do not swap these
// two statements: their order is the invariant this comment states.
func (e *Engine) recordExtractFailureLocked(key string, policy *Policy, reason string) {
	e.counters.ExtractFailures.Add(1)
	e.logf("event=extract_fail node=%s policy=%s reason=%s",
		e.tagLocked(key), policyLabel(policy), reason)
}

// extractFailurePolicy resolves the extract policy a failed plan belongs to:
// an on_missing fallback names the fixed policy in Policy, so the extract
// policy is carried separately.
func extractFailurePolicy(plan ReturnPlan) *Policy {
	if plan.ReasonPolicy != nil {
		return plan.ReasonPolicy
	}
	if plan.Policy != nil && plan.Policy.Kind == PolicyExtract {
		return plan.Policy
	}
	return plan.Policy
}

// installPlanLocked transitions a cooling node per its plan: evict drops it,
// cool records the deadline/job and schedules the single scheduler entry. The
// caller holds e.mu.
func (e *Engine) installPlanLocked(state *nodeState, key string, plan ReturnPlan) {
	if plan.Policy == nil {
		plan.Policy = e.planner.cycle
	}
	if plan.Action == ReturnEvict {
		e.evictNodeLocked(state, key, plan.Policy, plan.Reason)
		return
	}
	if state.status != nodeCooling || state.coolingAt.IsZero() {
		state.coolingAt = e.clock.Now()
	}
	state.status = nodeCooling
	state.plan = plan
	state.attempt = plan.Attempt
	e.planSeq++
	state.planGen = e.planSeq
	if plan.GateScope != "" {
		gate := gateKey{Scope: plan.GateScope, Gate: plan.GateName}
		e.gates[gate] = plan.Due
		e.logf("event=gate_set scope=%s gate=%s due=%s",
			plan.GateScope, plan.GateName, formatInstant(plan.Due))
		e.markDirtyLocked()
	}
	e.logf("event=node_cooling node=%s policy=%s due=%s",
		e.tagLocked(key), policyLabel(plan.Policy), formatInstant(plan.Due))
	switch {
	case plan.Job != jobNone && plan.RunNow:
		e.enqueueJobLocked(state, key, plan)
	case plan.Job != jobNone:
		e.enqueueLocked(schedulerEntry{
			due: plan.Due, key: key, gen: state.planGen, job: plan.Job,
		})
	case !plan.Due.IsZero():
		e.enqueueLocked(schedulerEntry{due: plan.Due, key: key, gen: state.planGen})
	}
	if persistsDeadline(plan.Policy) && !plan.Due.IsZero() {
		e.persisted[key] = stateNode{Key: key, DueAt: plan.Due, Policy: plan.Policy.Name}
		e.markDirtyLocked()
	}
	e.updateCoolingGaugeLocked()
}

// evictNodeLocked drops the node until the next wave re-admits it. The caller
// holds e.mu.
func (e *Engine) evictNodeLocked(state *nodeState, key string, policy *Policy, reason string) {
	state.status = nodeRemoved
	state.plan = ReturnPlan{}
	state.attempt = 0
	state.planGen = 0
	state.coolingAt = time.Time{}
	delete(e.persisted, key)
	e.updateCoolingGaugeLocked()
	e.markDirtyLocked()
	e.logf("event=node_evicted node=%s policy=%s reason=%s",
		e.tagLocked(key), policyLabel(policy), reason)
}

// returnNodeLocked makes a cooling node available again. The caller holds
// e.mu.
func (e *Engine) returnNodeLocked(state *nodeState, key string) {
	policy := state.plan.Policy
	cooled := int64(0)
	if !state.coolingAt.IsZero() {
		cooled = e.clock.Now().Sub(state.coolingAt).Milliseconds()
	}
	state.status = nodeAvailable
	state.plan = ReturnPlan{}
	state.attempt = 0
	state.planGen = 0
	state.coolingAt = time.Time{}
	delete(e.persisted, key)
	e.updateCoolingGaugeLocked()
	e.markDirtyLocked()
	if policy != nil {
		e.logf("event=node_returned node=%s policy=%s cooled_ms=%d",
			e.tagLocked(key), policyLabel(policy), cooled)
	}
}

// chainFailLocked applies the chain's on_failure branch. The caller holds
// e.mu.
func (e *Engine) chainFailLocked(state *nodeState, key string, chain *Policy, reason string, now time.Time) {
	e.logf("event=chain_failed node=%s policy=%s reason=%s",
		e.tagLocked(key), policyLabel(chain), reason)
	e.installPlanLocked(state, key, chain.chainFailure(now, reason))
}

// policyLabel is the counter/log label for a policy: the built-in cycle has no
// configured name.
func policyLabel(policy *Policy) string {
	if policy == nil || policy.Name == "" {
		return string(PolicyCycle)
	}
	return policy.Name
}

// persistsDeadline reports whether the policy's deadline belongs in the state
// file (§6.5.6): probe and chain progress never is.
func persistsDeadline(policy *Policy) bool {
	return policy != nil && (policy.Kind == PolicyFixed || policy.Kind == PolicyExtract)
}

// tagLocked resolves the current snapshot tag of a key for log lines. The
// caller holds e.mu.
func (e *Engine) tagLocked(key string) string {
	index, ok := e.indexByKey[key]
	if !ok {
		return key
	}
	snapshot := e.snapshot.Load()
	if snapshot == nil || index >= len(snapshot.Candidates) {
		return key
	}
	return snapshot.Candidates[index].Tag
}

// formatInstant renders a due time for a log line; the zero time is "-".
func formatInstant(instant time.Time) string {
	if instant.IsZero() {
		return "-"
	}
	return instant.UTC().Format(time.RFC3339)
}

// logf writes one §6.5.8 event line. Probe/extract payloads, headers and
// credentials are never passed here.
func (e *Engine) logf(format string, args ...any) {
	if e.logOut == nil {
		return
	}
	_, _ = fmt.Fprintf(e.logOut, "rotate: "+format+"\n", args...)
}
