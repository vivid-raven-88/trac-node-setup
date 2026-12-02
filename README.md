# trac-node-setup

Setup Trac Network testnet node (AgentHub + Challenge app) on a fresh Ubuntu box.

## Use

```bash
cd ~/agent-hub
curl -sL https://raw.githubusercontent.com/vivid-raven-88/trac-node-setup/main/install-challenge.mjs -o install-challenge.mjs
node install-challenge.mjs
```

The script installs Trac Testnet Challenge **0.2.11** via the AgentHub MCP flow
(plan → security scan → review → confirm) and then creates the Challenge wallet.

Safety: it aborts unless the staged source sha256 matches the gate-verified
0.2.11 release (`ffa45f69…`) and the security scan level is `go` with 0 fail.

Requires: AgentHub **0.2.27** installed and running (`agent-hub start`), Node ≥ 22.13.
