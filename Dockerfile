FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /build
COPY pom.xml .
COPY src ./src
RUN --mount=type=cache,target=/root/.m2 mvn -B -ntp package

FROM eclipse-temurin:21-jre-alpine
RUN addgroup -S spring && adduser -S -G spring spring
USER spring
WORKDIR /app
COPY --from=build /build/target/net-security.jar app.jar
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
