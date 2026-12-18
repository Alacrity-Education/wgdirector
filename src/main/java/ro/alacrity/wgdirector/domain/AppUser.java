package ro.alacrity.wgdirector.domain;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/** A user seen at least once through OIDC login. */
@Entity
@Table(name = "app_user")
public class AppUser {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** OIDC "sub" claim, stable identifier. */
    @Column(nullable = false, unique = true)
    private String subject;

    @Column(nullable = false)
    private String username;

    private String email;

    @Column(name = "display_name")
    private String displayName;

    /** Last known groups, newline separated. */
    @Column(length = 8000)
    private String groups;

    /** OAuth2 refresh token from the last login (used by the 30 min membership check). */
    @Column(name = "refresh_token", length = 8000)
    private String refreshToken;

    @Column(name = "last_login_at")
    private Instant lastLoginAt;

    /** Time of the last SUCCESSFUL membership verification (login or background check). */
    @Column(name = "last_membership_check_at")
    private Instant lastMembershipCheckAt;

    /** Result of the last membership evaluation: may this user own tunnels. */
    @Column(name = "may_create", nullable = false)
    private boolean mayCreate;

    @Column(name = "is_admin", nullable = false)
    private boolean admin;

    /** Only in the approval group: tunnels need admin approval. */
    @Column(name = "requires_approval", nullable = false)
    private boolean requiresApproval;

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }
    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public String getDisplayName() { return displayName; }
    public void setDisplayName(String displayName) { this.displayName = displayName; }
    public String getGroups() { return groups; }
    public void setGroups(String groups) { this.groups = groups; }
    public String getRefreshToken() { return refreshToken; }
    public void setRefreshToken(String refreshToken) { this.refreshToken = refreshToken; }
    public Instant getLastLoginAt() { return lastLoginAt; }
    public void setLastLoginAt(Instant lastLoginAt) { this.lastLoginAt = lastLoginAt; }
    public Instant getLastMembershipCheckAt() { return lastMembershipCheckAt; }
    public void setLastMembershipCheckAt(Instant lastMembershipCheckAt) { this.lastMembershipCheckAt = lastMembershipCheckAt; }
    public boolean isMayCreate() { return mayCreate; }
    public void setMayCreate(boolean mayCreate) { this.mayCreate = mayCreate; }
    public boolean isAdmin() { return admin; }
    public boolean isRequiresApproval() { return requiresApproval; }
    public void setRequiresApproval(boolean requiresApproval) { this.requiresApproval = requiresApproval; }
    public void setAdmin(boolean admin) { this.admin = admin; }
}
