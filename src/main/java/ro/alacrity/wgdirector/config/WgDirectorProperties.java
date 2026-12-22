package ro.alacrity.wgdirector.config;

import java.time.Duration;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * All application settings live under the {@code wgdirector.*} prefix.
 * Every value can be supplied through application.yml or environment variables
 * (relaxed binding, e.g. WGDIRECTOR_ROUTER_PASSWORD).
 */
@ConfigurationProperties(prefix = "wgdirector")
public record WgDirectorProperties(
        @DefaultValue Security security,
        @DefaultValue Addressing addressing,
        @DefaultValue Router router,
        @DefaultValue Client client,
        @DefaultValue Membership membership,
        @DefaultValue Scrub scrub) {

    /** OIDC / authorization settings. */
    public record Security(
            /** Name of the ID-token / userinfo claim that carries the user's groups. */
            @DefaultValue("groups") String groupsClaim,
            /** Members of any of these groups may create and manage their own tunnels. */
            @DefaultValue("wgdirector-users") List<String> userGroups,
            /** Members of any of these groups may manage the tunnels of all users. */
            @DefaultValue("wgdirector-admins") List<String> adminGroups,
            /** Spring Security client registration id used for login. */
            @DefaultValue("authentik") String registrationId,
            /** Maximum tunnels a non-admin user may own (0 = unlimited). */
            @DefaultValue("10") int maxTunnelsPerUser,
            /**
             * Members of any of these groups may create tunnels, but each tunnel must be approved by an
             * admin before it can be enabled. Once approved the owner can toggle it freely.
             * Membership of a user or admin group takes precedence (no approval needed).
             */
            @DefaultValue("wgdirector-requesters") List<String> approvalGroups,
            /** Maximum tunnels awaiting approval per requester. */
            @DefaultValue("2") int maxPendingPerUser,
            /** Absolute session lifetime; after this the user must log in again (re-reads groups). */
            @DefaultValue("8h") Duration maxSessionAge) {

        public boolean inAdminGroups(java.util.Collection<String> groups) {
            return anyIn(adminGroups, groups);
        }

        public boolean inUserGroups(java.util.Collection<String> groups) {
            return anyIn(userGroups, groups);
        }

        public boolean inApprovalGroups(java.util.Collection<String> groups) {
            return anyIn(approvalGroups, groups);
        }

        /** Exact, case-sensitive match of any configured (non-blank) group name. */
        private static boolean anyIn(List<String> configured, java.util.Collection<String> groups) {
            return configured != null && groups != null && configured.stream()
                    .filter(c -> c != null && !c.isBlank()).map(String::strip).anyMatch(groups::contains);
        }
    }

    /**
     * Address classes. A requested remote network must lie inside one of the {@code available}
     * classes. Whitelist entries allow, blacklist entries deny; when several entries contain the
     * requested network the most specific one (longest prefix) wins. A requested network that
     * overlaps a more specific blacklisted network is denied. Must never overlap another tunnel.
     */
    public record Addressing(
            @DefaultValue("10.0.0.0/8") List<String> available,
            @DefaultValue List<String> whitelist,
            @DefaultValue List<String> blacklist,
            /** Router-side address used for single-IP (/32) tunnels (point-to-point). */
            @DefaultValue("10.255.255.1") String ptpRouterAddress,
            /** Smallest prefix length a user may request (e.g. 24 = nothing bigger than a /24). Admins are exempt. */
            @DefaultValue("24") int minUserPrefix,
            /**
             * Also reject networks that overlap addresses configured on the router (non-WGDIR
             * /ip/address) or more-specific routes (/ip/route) already present on the router.
             */
            @DefaultValue("true") boolean checkRouter,
            /**
             * Optional pool for automatic assignment (e.g. 10.12.31.0/24). When set, each new tunnel gets the next
             * free block of {@code autoAllocatePrefix} from it; users no longer type a network (admins still may).
             */
            @DefaultValue("") String autoAllocatePool,
            /** Prefix length of automatically assigned blocks; /30 = router .1, client .2. */
            @DefaultValue("30") int autoAllocatePrefix) {
    }

    /** MikroTik RouterOS API connection. */
    public record Router(
            @DefaultValue("127.0.0.1") String host,
            /** 8729 API-SSL (default), 8728 plain API. */
            @DefaultValue("8729") int port,
            @DefaultValue("true") boolean tls,
            /** Verify the router TLS certificate (only disable for testing). */
            @DefaultValue("true") boolean tlsVerify,
            /** Optional PEM file with a CA / self-signed certificate to trust for API-SSL. */
            String tlsTrustCertificate,
            String username,
            String password,
            /**
             * Optional shell command whose stdout is the password (e.g. curl/wget against a
             * secret store). Used when {@code password} is empty. Output is trimmed.
             */
            String passwordCommand,
            /** Optional shell command whose stdout is the username; used when {@code username} is empty. */
            String usernameCommand,
            @DefaultValue("30s") Duration commandTimeout,
            @DefaultValue("10s") Duration connectTimeout,
            @DefaultValue("30s") Duration readTimeout,
            /** How long credentials obtained via command are cached. */
            @DefaultValue("10m") Duration credentialsCacheTtl,
            /** Public hostname/IP that clients use as Endpoint. */
            @DefaultValue("vpn.example.org") String endpointHost,
            @DefaultValue("51820") int listenPortMin,
            @DefaultValue("52819") int listenPortMax,
            /** Prefix for created WireGuard interface names: prefix + hex id, e.g. wgdir-0A1B. */
            @DefaultValue("wgdir-") String interfacePrefix,
            @DefaultValue("1420") int mtu,
            /**
             * Must be set to true to start with tls=false or tlsVerify=false (router password,
             * WireGuard private keys and PSKs would travel unprotected). Dev/test only.
             */
            @DefaultValue("false") boolean allowInsecure) {
    }

    /** Defaults rendered into generated client configs. */
    public record Client(
            /** AllowedIPs for the client side (what the client routes into the tunnel). */
            @DefaultValue("10.0.0.0/8") List<String> allowedIps,
            @DefaultValue List<String> dns,
            @DefaultValue("25") int persistentKeepalive) {
    }

    /** Periodic group-membership re-check. */
    public record Membership(
            @DefaultValue("30m") Duration checkInterval,
            /** oidc-refresh (refresh token stored at login) or authentik-api. */
            @DefaultValue("oidc-refresh") String source,
            @DefaultValue Authentik authentik,
            /**
             * oidc-refresh only: when a user with enabled tunnels has no stored refresh token
             * (offline_access not granted) their membership cannot be verified. true = treat as
             * lost permission and disable the tunnels (secure default); false = treat it as a lookup
             * error, i.e. skip the user until {@code maxStaleness} has passed, then revoke.
             */
            @DefaultValue("true") boolean revokeWithoutRefreshToken,
            /**
             * Fail closed: when a user's membership could not be verified successfully for longer
             * than this (IdP errors), their tunnels are disabled as if permission was revoked.
             */
            @DefaultValue("2h") Duration maxStaleness) {

        public record Authentik(
                /** e.g. https://auth.example.org */
                String baseUrl,
                String token,
                /** Optional shell command printing the API token. */
                String tokenCommand) {
        }
    }

    /** Nightly router scrub. */
    public record Scrub(
            @DefaultValue("0 30 3 * * *") String cron,
            /** When true diverged/missing/orphaned entries are corrected; when false only logged. */
            @DefaultValue("true") boolean correct) {
    }
}
