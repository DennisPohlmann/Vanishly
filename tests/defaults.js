// The tests below were written when POST /api/v1/share and POST /api/v1/open
// were on by default; they keep testing them (and the MCP tools on them), so
// they switch them on unless a test sets them itself. config.test.js and
// tests/downloads.test.js check the real defaults.
import { loadConfig as load } from '../src/config.js';

/** @param {Record<string, string | undefined>} env */
export const loadConfig = (env) =>
  load({ API_SERVER_CREATE_ENABLE: 'true', API_SERVER_OPEN_ENABLE: 'true', MCP_SERVER_CREATE_ENABLE: 'true', MCP_SERVER_OPEN_ENABLE: 'true', ...(env.API_ENABLE === 'false' ? {} : { MCP_ENABLE: 'true' }), ...env });
