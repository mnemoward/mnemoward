#!/usr/bin/env node
// npm entry point for the MCP server. The vault lives in ~/.mnemoward by
// default (not inside node_modules); MNEMOWARD_VAULT overrides it.
'use strict';
const path = require('path');
const os = require('os');
if (!process.env.MNEMOWARD_VAULT) process.env.MNEMOWARD_VAULT = path.join(os.homedir(), '.mnemoward', 'vault');
require('../mcp/server.js');
