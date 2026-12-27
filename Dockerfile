FROM node:22-alpine
LABEL org.opencontainers.image.title="is-this-skill-safe" \
      org.opencontainers.image.description="Check agent skills for prompt injection and exfiltration before installing them." \
      org.opencontainers.image.source="https://github.com/9bzero/is-this-skill-safe" \
      org.opencontainers.image.licenses="MIT"
ENV NODE_ENV=production
WORKDIR /app
COPY package.json README.md LICENSE ./
COPY SKILL.md ./
COPY src ./src
COPY benchmark ./benchmark
USER node
ENTRYPOINT ["node", "/app/src/cli.js"]
CMD ["--help"]
