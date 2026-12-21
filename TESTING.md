# Selbst testen

Alles lokal, keine Cloud. Reihenfolge beliebig.

## A) Globales Release-Gate (nur Autoren-Rechner, optional - nicht Teil dieses Repos)

Das Gate läuft bei **jedem** `git commit` (global via `core.hooksPath`), fail-closed.

```bash
# Test 1 - sauberer Commit -> PASS
tmp=$(mktemp -d); cd "$tmp"; git init -q
printf '.env\n*.key\n*.pem\n*.sqlite\n*.db\n__pycache__/\n.pytest_cache/\n' > .gitignore
printf 'x=1\n' > app.py
git add . && git commit -m ok          # -> "[GATE:PRE-RELEASE] ... Status: PASS"

# Test 2 - Debug-Artefakt -> BLOCK (exit 1)
printf 'console.%s("x")\n' log >> app.py && git add app.py
git commit -m dbg                      # -> "Status: BLOCKED", Commit abgelehnt

# Test 3 - .env gestaged -> BLOCK
printf 'FOO=bar\n' > .env && git add -f .env
git commit -m env                      # -> BLOCK [3]/[5]

# Test 4 - getrackt-aber-ignoriert -> interaktive Rückfrage
printf 'aaaaaaaaaaaaaa\n' > secret.key && git add -f secret.key
git commit -m key                      # -> fragt: "[r]emove / Enter=abbrechen"
```

Gate-Datei: `%LOCALAPPDATA%\hermes\scripts\release_gate_commit.py`
Verdrahtung: `git config --global core.hooksPath` = `%LOCALAPPDATA%\hermes\git-hooks`
Kill-Switch (nur bewusst, einmalig): `RELEASE_GATE_DISABLE=1 git commit ...`

## B) RAG-Projekt (local-rag-rbac)

```bash
cd local-rag-rbac

# Modelle (einmalig)
ollama pull bge-m3
ollama pull qwen2.5:3b

# Tests: 22 Faelle (5 positiv, 3 out-of-scope, 2 RBAC, 2 Chunk-ACL, 1 Prompt-Injection, 1 Flooding, 1 adaptiv, 1 IAM, 1 Judge, 1 Audit, 3 Red-Team, 1 Report)
.venv/Scripts/python -m pytest test_rag_pipeline.py -v -s

# Demo neu rendern (echte Ausgabe) + im Browser oeffnen
.venv/Scripts/python demo.py
start docs/demo.html            # fertiges Bild: docs/demo.png
```

Erwartung: pytest 22/22 grün (~7-11 min inkl. Index-/Flooding-Aufbau); RBAC ohne Recht → `BLOCKED_NO_EVIDENCE`, mit Recht → beantwortet.

## C) READMEs (DE + EN)

Jedes Projekt hat einen englischen (`README.md`) und einen deutschen (`README.de.md`)
README, querverlinkt in Zeile 1 (`🌐 [English] … · [Deutsch] …`).

Tipp: Beim Testen des Gates ggf. mit `git commit --no-verify` NICHT umgehen - das ist per
`tool_guard` gesperrt und genau der Sinn der Sache.
