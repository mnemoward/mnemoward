#!/usr/bin/env node
// npm entry point for the owner CLI (init, import, grant, feed, forget, verify).
// Same default vault as the MCP server: ~/.mnemoward/vault.
'use strict';
const path = require('path');
const os = require('os');
if (!process.env.MNEMOWARD_VAULT) process.env.MNEMOWARD_VAULT = path.join(os.homedir(), '.mnemoward', 'vault');
require('../mcp/cli.js');
