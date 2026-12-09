"""azgov_assess - Azure governance assessment engine for the AzGovViz Copilot CLI plugin.

Pipeline: intake questionnaire -> AzGovViz (PowerShell) -> Azure Resource Graph inventory -> Azure/review-checklists
evaluation -> deterministic governance analysis + sovereignty / AI security / migration layers -> remediation
plan -> Word, PDF and self-contained HTML documents.

Only the Python standard library is used so the engine runs anywhere Python 3.9+ is available.
"""

__version__ = "2.1.0"
TOOL_NAME = "azgovviz-assessment"
