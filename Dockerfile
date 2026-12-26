FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY SKILL.md README.md LICENSE ./
USER node
ENTRYPOINT ["node", "/app/src/cli.js"]
CMD ["--help"]
