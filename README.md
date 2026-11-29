# Repo-Scanner

Finds leaked secrets and private data in a code project before you publish it – fully local and read-only.
Runs at http://localhost:41821

Point it at a folder or a GitHub link. It reads every file and tells you what should not be in there – API keys, passwords, private keys, `.env` files, e-mail addresses, phone numbers, `C:\Users\<name>` paths, home-network IPs, random-looking tokens, and (with a local AI model) real names, addresses and private notes. If there is nothing, it says so: **Clean – nothing found**.

## How it scans

1. **Fast rules** – regex checks for keys and tokens (OpenAI, Anthropic, GitHub, Hugging Face, Google, AWS, Stripe, Slack, Discord, Telegram, npm, GitLab, Groq, Replicate, xAI, SendGrid, Twilio, JWT …), passwords in configs, connection strings with credentials, private keys and key files, `.env` files, e-mails, phone numbers, user paths, private IPs and high-entropy strings. Obvious placeholders (`sk-your-key-here`, `${DB_PASSWORD}`, `user@example.com` …) are ignored.
2. **Local AI (optional)** – a model running in [Ollama](https://ollama.com) looks at every hit in context (real secret or just an example?). It also judges every *full name* (first name + surname) and *street address* found in the text files: real private person, public figure, sample data (Max Mustermann) or not a name at all. Normal comments and UI texts are never reported – in any language. Default is the largest Gemma model that fits your GPU; you can pick any installed model.

**Git history** (on by default, can be switched off): every added line in every commit – including files that were deleted later – plus commit messages and commit authors. A secret you deleted last week is still public if it was pushed once.

`node_modules`, `.git` internals, binary files, huge files and files ignored by `.gitignore` are skipped (all adjustable).

## What you get

- One entry per finding: file, line (or commit), category, severity, the value **masked** (e.g. `sk-ant-…3f9a`) and a short reason. Low-severity findings that are not secrets (a home-network IP, a name the AI is unsure about) show their first words readable, so you can judge them at a glance.
- A summary on top: `3 problems in 2 files` or `Clean – nothing found`.
- Live progress, cancel button, Markdown export of the report.
- Settings (saved in `data/`): categories on/off, your own forbidden words (e.g. your name), an allow-list for values (`*@users.noreply.github.com`, `192.168.1.*` …) and for files/folders, size limits.

## Privacy & safety

- **Read-only.** The scanned project is never changed. Git is only used with read commands, and repo hooks/filters (fsmonitor, external diff, textconv, LFS) are switched off.
- **Nothing leaves your PC.** The server listens on `127.0.0.1` only; the only other connection is to Ollama on `127.0.0.1`. GitHub links are cloned into `data/clones/` and deleted right after the scan.
- **No Ollama? No problem.** The rule stage always runs; the app shows *AI check off – start Ollama / pull a model*.
- Secrets are always masked in the UI and in the exported report.

## Use with Glowline

⚙ Settings → Apps → **+ Add app** → paste `https://github.com/Moris2255/repo-scanner`.

## Run without Glowline

Needs [Node.js](https://nodejs.org) 20+ and Git (for GitHub links and the history scan). No other dependencies.

```
npm install
npm start
```

Then open http://localhost:41821 in your browser. For the AI check install Ollama and pull a model, e.g. `ollama pull gemma3`.

## Tests

```
npm test
```

Builds two throw-away git repos in `data/test-run/` – one with planted **fake** secrets and made-up personal data, one clean – and checks that every planted item is found, the clean one reports *Clean – nothing found*, nothing in the scanned repos changes, the app works without Ollama and the HTTP API only accepts local requests. Add `-- --no-ai` or `-- --no-net` to skip the Ollama or GitHub part.

## License

MIT
