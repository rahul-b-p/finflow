FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /build
COPY backend/pom.xml ./
RUN mvn -B -ntp dependency:go-offline
COPY backend/api/openapi/finflow-rbac-api.yaml ./api/openapi/finflow-rbac-api.yaml
COPY backend/src ./src
RUN mvn -B -ntp -DskipTests package && cp target/finflow-backend-*.jar /build/app.jar

FROM eclipse-temurin:17-jre-alpine
RUN addgroup -S finflow && adduser -S -G finflow finflow
WORKDIR /app
COPY --from=build /build/app.jar app.jar
USER finflow
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
