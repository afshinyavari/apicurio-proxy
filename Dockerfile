FROM registry.access.redhat.com/ubi9/openjdk-21-runtime:1.24-5.1795165349@sha256:e4190dfd1088220a0e3a63713e0cf9d5e42c277d2a06583db477b4baa60d4693
WORKDIR /deployments
COPY target/quarkus-app/lib/ lib/
COPY target/quarkus-app/*.jar ./
COPY target/quarkus-app/app/ app/
COPY target/quarkus-app/quarkus/ quarkus/
COPY policy.yaml /opt/rbac/policy.yaml
EXPOSE 8082 8443
ENTRYPOINT ["java", "-jar", "quarkus-run.jar"]
