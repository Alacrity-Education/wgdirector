package ro.alacrity.wgdirector.security;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import ro.alacrity.wgdirector.config.WgDirectorProperties;

/** Pure helper: parses the groups claim and maps groups to application roles. */
public class GroupMapper {

    public static final String ROLE_USER = "ROLE_USER";
    public static final String ROLE_ADMIN = "ROLE_ADMIN";
    /** Marks a user whose tunnels need admin approval (granted together with ROLE_USER). */
    public static final String ROLE_REQUESTER = "ROLE_REQUESTER";

    private final WgDirectorProperties.Security props;

    public GroupMapper(WgDirectorProperties.Security props) {
        this.props = props;
    }

    public String claimName() {
        return props.groupsClaim();
    }

    /** Parses a claim value that is a collection of strings or one comma separated string (group names may contain spaces). */
    public Set<String> parseGroups(Object claim) {
        Set<String> out = new LinkedHashSet<>();
        if (claim instanceof Collection<?> c) {
            for (Object o : c) {
                if (o != null && !o.toString().isBlank()) {
                    out.add(o.toString().trim());
                }
            }
        } else if (claim instanceof String s) {
            for (String part : s.split(",")) {
                if (!part.isBlank()) {
                    out.add(part.trim());
                }
            }
        }
        return out;
    }

    /** Groups from the first of the given claim maps that contains the configured claim. */
    @SafeVarargs
    public final Set<String> groupsFrom(Map<String, Object>... claimMaps) {
        for (Map<String, Object> m : claimMaps) {
            if (m != null && m.get(props.groupsClaim()) != null) {
                return parseGroups(m.get(props.groupsClaim()));
            }
        }
        return Set.of();
    }

    public boolean isAdmin(Set<String> groups) {
        return groups.contains(props.adminGroup());
    }

    public boolean mayCreate(Set<String> groups) {
        return groups.contains(props.userGroup()) || isAdmin(groups) || requiresApproval(groups);
    }

    /** Only in the approval group (not user/admin): tunnels need admin approval before enabling. */
    public boolean requiresApproval(Set<String> groups) {
        return groups.contains(props.approvalGroup()) && !groups.contains(props.userGroup()) && !isAdmin(groups);
    }

    public List<GrantedAuthority> authorities(Set<String> groups) {
        List<GrantedAuthority> out = new java.util.ArrayList<>();
        if (mayCreate(groups)) {
            out.add(new SimpleGrantedAuthority(ROLE_USER));
        }
        if (isAdmin(groups)) {
            out.add(new SimpleGrantedAuthority(ROLE_ADMIN));
        }
        if (requiresApproval(groups)) {
            out.add(new SimpleGrantedAuthority(ROLE_REQUESTER));
        }
        return out;
    }
}
