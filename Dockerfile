# BUG: Using very old Node version with known CVEs
FROM node:14-alpine

# BUG: Running as root - no USER directive
WORKDIR /app

# BUG: Copying everything including .env and secrets
COPY . .

# BUG: Installing dev dependencies in production
RUN npm install

# BUG: Exposing secrets as environment variables baked into image
ENV JWT_SECRET=supersecret123
ENV DB_PASSWORD=admin1234
ENV API_KEY=sk-prod-abc123xyz789-REAL-KEY

# BUG: Exposing unnecessary port range
EXPOSE 3000

CMD ["node", "index.js"]
