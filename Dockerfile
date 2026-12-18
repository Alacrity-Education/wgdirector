# ---- Build stage: compile, split the boot jar into layers, jlink a runtime --
FROM eclipse-temurin:25-jdk-alpine AS build
WORKDIR /build
COPY .mvn .mvn
COPY mvnw pom.xml ./
# Dependencies in their own layer (works with the classic builder and BuildKit alike).
RUN ./mvnw -B -q dependency:go-offline
COPY src src
RUN ./mvnw -B -q -Dmaven.test.skip=true package \
 && cp target/wgdirector-*.jar /build/app.jar

# Layered extraction (dependencies / spring-boot-loader / snapshot-dependencies / application).
RUN java -Djarmode=tools -jar app.jar extract --layers --launcher --destination /build/extracted

# Custom runtime: modules found by jdeps plus a safe explicit list for things that are
# loaded reflectively or via ServiceLoader (TLS EC ciphers, JNDI, JDBC, JMX, SPNEGO, ImageIO for QR codes).
RUN mkdir /build/jar && cd /build/jar && unzip -q ../app.jar \
 && DEPS=$(jdeps --ignore-missing-deps -q --multi-release 25 --print-module-deps \
        --class-path 'BOOT-INF/lib/*' BOOT-INF/classes 2>/dev/null || true) \
 && echo "jdeps: $DEPS" \
 && jlink \
      --add-modules "${DEPS:+$DEPS,}java.base,java.logging,java.naming,java.sql,java.management,java.instrument,java.security.jgss,java.net.http,java.desktop,jdk.crypto.ec,jdk.management,jdk.unsupported,jdk.zipfs" \
      --strip-debug --no-man-pages --no-header-files --compress=zip-9 \
      --output /opt/runtime

# ---- Runtime stage ---------------------------------------------------------
# Not distroless on purpose: the app runs shell commands (SecretCommand, e.g.
# wgdirector.router.password-command with curl/wget) to fetch credentials, so the
# image needs /bin/sh, wget (busybox) and curl. Trade-off: a few MB of Alpine userland
# and curl's dependencies in exchange for working credential commands.
FROM alpine:3
RUN apk add --no-cache curl ca-certificates \
 && addgroup -S -g 10001 wgdirector \
 && adduser -S -u 10001 -G wgdirector -H -s /sbin/nologin wgdirector

COPY --from=build /opt/runtime /opt/runtime
WORKDIR /app
COPY --from=build /build/extracted/dependencies/ ./
COPY --from=build /build/extracted/spring-boot-loader/ ./
COPY --from=build /build/extracted/snapshot-dependencies/ ./
COPY --from=build /build/extracted/application/ ./

LABEL org.opencontainers.image.title="WGDirector" \
      org.opencontainers.image.source="https://github.com/alacrity-education/wgdirector" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

# Only /tmp needs to be writable (run with read_only: true + tmpfs /tmp).
ENV PATH="/opt/runtime/bin:${PATH}" \
    JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -Djava.io.tmpdir=/tmp"
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/actuator/health/liveness || exit 1
ENTRYPOINT ["java", "org.springframework.boot.loader.launch.JarLauncher"]
