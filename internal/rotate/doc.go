// Package rotate implements exit rotation for the mixed proxy: a fixed slot
// ring pinned to pool nodes, per-hit first-flight retry, and a status-only
// control surface. Three rotation modes select who owns an exit: common
// (every client shares one exit), per-ip (every client address keeps its own
// exit until it rotates it or the exit dies), and per-hit (every hit takes
// the next exit for its destination).
package rotate
