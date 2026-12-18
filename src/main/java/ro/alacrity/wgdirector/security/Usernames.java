package ro.alacrity.wgdirector.security;

/** Chooses the display/login name for a user, refusing reserved or forged values. */
final class Usernames {

    private Usernames() {
    }

    /**
     * Returns {@code preferred} unless it is blank, the reserved name "system" (case-insensitive) or
     * contains control characters, in which case the (IdP-controlled, unique) subject is used.
     */
    static String resolve(String preferred, String subject) {
        if (preferred == null || preferred.isBlank() || "system".equalsIgnoreCase(preferred.strip())
                || preferred.chars().anyMatch(Character::isISOControl)) {
            return subject;
        }
        return preferred;
    }
}
