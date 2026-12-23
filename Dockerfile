FROM registry.access.redhat.com/ubi9/openjdk-21-runtime:1.24-14@sha256:1d1932600389c86b41a69b5df439066702cc0e4933ba28df395b154958646b60
WORKDIR /deployments
COPY target/quarkus-app/lib/ lib/
COPY target/quarkus-app/*.jar ./
COPY target/quarkus-app/app/ app/
COPY target/quarkus-app/quarkus/ quarkus/
COPY policy.yaml /opt/rbac/policy.yaml
EXPOSE 8082 8443
ENTRYPOINT ["java", "-jar", "quarkus-run.jar"]
