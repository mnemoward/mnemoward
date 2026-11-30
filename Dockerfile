# Mnemoward MCP server (stdio). No dependencies.
#   docker build -t mnemoward-mcp .
#   docker run --rm -v mnemoward:/data mnemoward-mcp mnemoward init
#   docker run --rm -i -v mnemoward:/data -e MNEMOWARD_AGENT=claude-code mnemoward-mcp
FROM node:20-alpine
WORKDIR /app
COPY package.json README.md LICENSE NOTICE ./
COPY bin ./bin
COPY src ./src
COPY mcp/server.js mcp/cli.js mcp/vault.js ./mcp/
RUN ln -s /app/bin/mnemoward.js /usr/local/bin/mnemoward \
 && ln -s /app/bin/mnemoward-mcp.js /usr/local/bin/mnemoward-mcp \
 && mkdir -p /data && chown node:node /data
ENV MNEMOWARD_VAULT=/data/vault
VOLUME ["/data"]
USER node
CMD ["mnemoward-mcp"]
