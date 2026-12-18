package ro.alacrity.wgdirector.scrub;

/** Test-only bridge to the package-private comparison helper. */
final class RouterScrubServiceAccess {
    private RouterScrubServiceAccess() {
    }

    static boolean equal(String key, String a, String b) {
        return RouterScrubService.equal(key, a, b);
    }
}
