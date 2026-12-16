/**
 * The MCP Server Card, published at /.well-known/mcp/server-card.json.
 *
 * A machine-readable description of the MCP endpoint, so a client or a
 * crawler can learn what the server offers without first opening a session.
 * Built from the same SERVER_INFO and TOOLS the endpoint itself uses, so the
 * card cannot list a tool the server does not have.
 */
import config from './config.js';
import { SERVER_INFO, TOOLS, SUPPORTED_PROTOCOLS } from './mcp.js';
import { mcpEndpoint } from './pages/agents.js';
import { ISSUES_URL } from './pages/layout.js';

export function mcpServerCard(origin) {
  const gated = Boolean(config.mcpGatewayUrl);
  return {
    name: SERVER_INFO.name,
    title: 'cvefeed',
    version: SERVER_INFO.version,
    description:
      'Vulnerabilities ranked by real-world exploitation: search, read a CVE, list what is exploited, look up exploit code, and check which installed packages are affected.',
    websiteUrl: `${origin}/`,
    documentationUrl: `${origin}/llms.txt`,
    endpoint: {
      url: mcpEndpoint(origin),
      transport: 'streamable-http',
      protocolVersions: SUPPORTED_PROTOCOLS,
    },
    capabilities: {
      tools: { listChanged: false },
      resources: false,
      prompts: false,
    },
    authentication: gated
      ? { required: true, schemes: ['oauth2', 'bearer'] }
      : { required: false, schemes: [] },
    tools: TOOLS.map((tool) => ({ name: tool.name, description: tool.description })),
    contact: {
      url: ISSUES_URL,
      ...(config.contactEmail ? { email: config.contactEmail } : {}),
    },
  };
}
