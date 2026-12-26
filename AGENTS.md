<!-- agentic-assurance:v2 -->
# Assurance workflow

Before implementation, run `python .assurance/verify.py context --project . --json` (`py` on Windows).
Follow its next actions; read `.agents/rules/agentic-assurance.md` and the applicable skills for profile details.
Use hook feedback while editing and run `python .assurance/verify.py verify --project .` after each implementation loop.
Fix application code and collect real evidence autonomously; never weaken gates or edit protected controls.
Prepare one concrete review packet before involving a human for protected changes, exemptions or missing evidence contracts.
Never run `seal`, `harden` or `baseline` autonomously. Summarize results and material blockers instead of each check.
Model findings are candidates. Release requires separately protected CI statuses; local green is not release approval.
