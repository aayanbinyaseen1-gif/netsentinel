# Working on NetSentinel together

A step-by-step guide for the three of us. No previous Git experience needed.

## One-time setup

1. Accept the GitHub invitation email (or open https://github.com/notifications).
2. Get the code:

   ```bash
   git clone https://github.com/aayanbinyaseen1-gif/netsentinel.git
   cd netsentinel
   ```

3. Start it. The first run creates the virtual environment and generates the lab recordings
   (about 3 minutes):

   ```bash
   ./run.sh
   ```

   The dashboard opens at http://127.0.0.1:5050.

4. If you use Claude Code, open it in the `netsentinel` folder. It reads `CLAUDE.md`
   automatically, so your Claude follows the same rules as everyone else's.

## Every time you work on something

```bash
git switch main
git pull                                   # get everyone else's latest work
git switch -c yourname/what-you-are-doing  # e.g. ali/better-flow-filter
```

Make your changes, then check nothing broke:

```bash
.venv/bin/python -m pytest -q
```

Save and share your work:

```bash
git add <the files you changed>
git commit -m "Say what changed and why"
git push -u origin yourname/what-you-are-doing
```

Then open the link Git prints (or the repository page) and click **Create pull request**.
Ask a group member to look at it. When it is approved, click **Merge**, and everyone runs
`git pull` on `main` to get it.

## Avoiding conflicts

- Tell the group (WhatsApp or similar) which part you are working on, so two people don't
  edit the same file at once.
- Keep pull requests small: one feature or fix each.
- If Git reports a conflict, don't force anything. Ask Claude Code to explain the conflict and
  resolve it with you, or ask the group.

## Who does what (fill in)

| Member | Area |
|---|---|
| | |
| | |
| | |
