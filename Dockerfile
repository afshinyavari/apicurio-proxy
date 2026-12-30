FROM registry.access.redhat.com/ubi9/openjdk-21-runtime:1.24-17@sha256:b93ab85bbb317a3de389884ab84066b888a3fd9e447a24480281668704fdf21b
WORKDIR /deployments
COPY target/quarkus-app/lib/ lib/
COPY target/quarkus-app/*.jar ./
COPY target/quarkus-app/app/ app/
COPY target/quarkus-app/quarkus/ quarkus/
COPY policy.yaml /opt/rbac/policy.yaml
EXPOSE 8082 8443
ENTRYPOINT ["java", "-jar", "quarkus-run.jar"]
