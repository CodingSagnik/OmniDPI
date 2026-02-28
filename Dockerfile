# ── Stage 1: Build ──────────────────────────────────────────────────────────
FROM maven:3.9.6-eclipse-temurin-17 AS builder

WORKDIR /app
COPY pom.xml .
# Download dependencies first (layer-cached)
RUN mvn dependency:go-offline -q

COPY src ./src
RUN mvn clean package -q -DskipTests

# ── Stage 2: Runtime ─────────────────────────────────────────────────────────
FROM eclipse-temurin:17-jre-alpine

WORKDIR /app
COPY --from=builder /app/target/packet-analyzer-1.0-jar-with-dependencies.jar app.jar

# Render injects $PORT at runtime; default to 8080 for local use
ENV PORT=8080
EXPOSE 8080

ENTRYPOINT ["sh", "-c", "java -jar app.jar --port $PORT"]
