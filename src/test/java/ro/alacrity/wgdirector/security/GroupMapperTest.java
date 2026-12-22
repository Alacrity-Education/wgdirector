package ro.alacrity.wgdirector.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import ro.alacrity.wgdirector.config.WgDirectorProperties;

class GroupMapperTest {

    private static GroupMapper mapper(String claim) {
        return new GroupMapper(new WgDirectorProperties.Security(claim, java.util.List.of("users"), java.util.List.of("admins"), "authentik", 10, java.util.List.of("requesters"), 2, java.time.Duration.ofHours(8)));
    }

    private static Set<String> roles(GroupMapper m, Set<String> groups) {
        return m.authorities(groups).stream().map(a -> a.getAuthority()).collect(java.util.stream.Collectors.toSet());
    }

    @Test
    void arrayClaim() {
        GroupMapper m = mapper("groups");
        Set<String> g = m.groupsFrom(Map.of("groups", List.of("users", "other")));
        assertThat(g).containsExactlyInAnyOrder("users", "other");
        assertThat(roles(m, g)).containsExactly("ROLE_USER");
        assertThat(m.mayCreate(g)).isTrue();
        assertThat(m.isAdmin(g)).isFalse();
    }

    @Test
    void stringClaimIsCommaSeparatedOnly() {
        GroupMapper m = mapper("groups");
        Set<String> g = m.groupsFrom(Map.of("groups", "foo, admins ,bar baz"));
        assertThat(g).containsExactlyInAnyOrder("foo", "admins", "bar baz");
        assertThat(roles(m, g)).containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
        // A group name containing a space must not be split into an admin match.
        Set<String> g2 = m.groupsFrom(Map.of("groups", "foo admins"));
        assertThat(g2).containsExactly("foo admins");
        assertThat(m.isAdmin(g2)).isFalse();
    }

    @Test
    void missingClaimGivesNoRoles() {
        GroupMapper m = mapper("groups");
        Set<String> g = m.groupsFrom(Map.of("sub", "x"), null);
        assertThat(g).isEmpty();
        assertThat(m.authorities(g)).isEmpty();
        assertThat(m.mayCreate(g)).isFalse();
    }

    @Test
    void customClaimNameAndFallbackToSecondMap() {
        GroupMapper m = mapper("roles");
        Set<String> g = m.groupsFrom(Map.of("groups", List.of("admins")), Map.of("roles", List.of("users")));
        assertThat(g).containsExactly("users");
        assertThat(m.groupsFrom(Map.of("groups", List.of("admins")))).isEmpty();
    }

    @Test
    void nonStringClaimIgnored() {
        assertThat(mapper("groups").groupsFrom(Map.of("groups", 42))).isEmpty();
    }

    @Test
    void approvalGroupGetsUserAndRequesterRolesUnlessAlsoUserOrAdmin() {
        GroupMapper m = mapper("groups");
        assertThat(m.authorities(Set.of("requesters")).stream().map(a -> a.getAuthority()))
                .containsExactlyInAnyOrder(GroupMapper.ROLE_USER, GroupMapper.ROLE_REQUESTER);
        assertThat(m.requiresApproval(Set.of("requesters", "users"))).isFalse();
        assertThat(m.requiresApproval(Set.of("requesters", "admins"))).isFalse();
        assertThat(m.authorities(Set.of("requesters", "users")).stream().map(a -> a.getAuthority()))
                .containsExactly(GroupMapper.ROLE_USER);
    }

    @Test
    void eachRoleAcceptsAListOfGroups() {
        // the RLab mapping: ItAdmins are users and admins, Volunteers need approval
        GroupMapper m = new GroupMapper(new WgDirectorProperties.Security("groups", List.of("ItAdmins", "Staff"),
                List.of("ItAdmins"), "authentik", 10, List.of("Volunteers", " "), 2, java.time.Duration.ofHours(8)));
        assertThat(roles(m, Set.of("ItAdmins"))).containsExactlyInAnyOrder("ROLE_USER", "ROLE_ADMIN");
        assertThat(m.requiresApproval(Set.of("ItAdmins"))).isFalse();
        assertThat(roles(m, Set.of("Staff"))).containsExactly("ROLE_USER");
        assertThat(roles(m, Set.of("Volunteers"))).containsExactlyInAnyOrder("ROLE_USER", "ROLE_REQUESTER");
        assertThat(m.requiresApproval(Set.of("Volunteers"))).isTrue();
        assertThat(m.requiresApproval(Set.of("Volunteers", "ItAdmins"))).isFalse();
        assertThat(m.mayCreate(Set.of("itadmins", ""))).isFalse();   // exact, case-sensitive; blank entries ignored
    }

    @Test
    void commaSeparatedPropertyBindsToTrimmedList() {
        var src = new org.springframework.boot.context.properties.source.MapConfigurationPropertySource(Map.of(
                "wgdirector.security.user-groups", "ItAdmins, Staff",
                "wgdirector.security.approval-groups", "Volunteers"));
        var props = new org.springframework.boot.context.properties.bind.Binder(src)
                .bindOrCreate("wgdirector.security", WgDirectorProperties.Security.class);
        assertThat(props.userGroups()).containsExactly("ItAdmins", "Staff");
        assertThat(props.approvalGroups()).containsExactly("Volunteers");
        assertThat(props.adminGroups()).containsExactly("wgdirector-admins");
    }
}
