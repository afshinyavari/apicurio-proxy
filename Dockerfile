FROM registry.access.redhat.com/ubi9/openjdk-21-runtime:1.24-6@sha256:1b6aaa0c6a87d0edf75abdb4f57f52d49b3cd2a82bc23578323bec3c51aac1fe
WORKDIR /deployments
COPY target/quarkus-app/lib/ lib/
COPY target/quarkus-app/*.jar ./
COPY target/quarkus-app/app/ app/
COPY target/quarkus-app/quarkus/ quarkus/
COPY policy.yaml /opt/rbac/policy.yaml
EXPOSE 8082 8443
ENTRYPOINT ["java", "-jar", "quarkus-run.jar"]
