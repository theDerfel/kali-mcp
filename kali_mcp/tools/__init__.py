"""
Typed wrappers for the most used Kali tools.

Each wrapper:
- typed arguments via kwargs
- builds an argv list
- delegates to `runner.run` (shell=False)
- tries to parse structured output when applicable
- returns a standardized payload via `parser.raw_payload`
"""