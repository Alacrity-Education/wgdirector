package ro.alacrity.wgdirector.web;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.List;

/** Small formatting helpers exposed to templates as {@code fmt}. */
public final class ViewFormat {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'").withZone(ZoneOffset.UTC);

    public String time(Instant instant) {
        return instant == null ? "never" : TIME.format(instant);
    }

    /** Splits the newline separated group list stored on AppUser. */
    public List<String> lines(String value) {
        if (value == null || value.isBlank()) {
            return List.of();
        }
        return Arrays.stream(value.split("\\R")).map(String::trim).filter(s -> !s.isEmpty()).toList();
    }

    /** Human readable byte count. */
    public String bytes(Long value) {
        if (value == null) {
            return "unknown";
        }
        double v = value;
        String[] units = {"B", "KiB", "MiB", "GiB", "TiB"};
        int i = 0;
        while (v >= 1024 && i < units.length - 1) {
            v /= 1024;
            i++;
        }
        return i == 0 ? value + " B" : String.format(java.util.Locale.ROOT, "%.1f %s", v, units[i]);
    }

    /** Short form of an IdP subject for admin tables (usernames can be renamed, subjects cannot). */
    public String shortSubject(String subject) {
        if (subject == null || subject.isBlank()) {
            return "?";
        }
        return subject.length() <= 10 ? subject : subject.substring(0, 8) + "\u2026";
    }
}
