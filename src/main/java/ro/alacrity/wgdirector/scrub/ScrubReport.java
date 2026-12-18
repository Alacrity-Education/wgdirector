package ro.alacrity.wgdirector.scrub;

import java.time.Instant;
import java.util.List;

/** Outcome of one router scrub run. Messages never contain secrets. */
public record ScrubReport(Instant startedAt, Instant finishedAt, boolean failed, String failureMessage,
                          boolean correctMode, int tunnelsChecked, List<Finding> findings) {

    /** What happened to a finding. */
    public enum Action {
        /** Router state was changed to match the database. */
        CORRECTED,
        /** Divergence detected but left alone (pinned tunnel or correct=false). */
        DIVERGED,
        /** Orphaned / leftover entry removed. */
        ORPHAN_REMOVED,
        /** Reported only (unrecognised or unattributable comments); never touched. */
        IGNORED,
        /** A correction was attempted and failed. */
        FAILED
    }

    public record Finding(Action action, String hexId, String menu, String message) {
    }

    public long count(Action action) {
        return findings.stream().filter(f -> f.action() == action).count();
    }

    public static ScrubReport failure(Instant started, boolean correct, String message) {
        return new ScrubReport(started, Instant.now(), true, message, correct, 0, List.of());
    }
}
