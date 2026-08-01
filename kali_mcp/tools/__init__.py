"""
Wrappers tipados para as ferramentas mais usadas do Kali.

Cada wrapper:
- argumentos tipados via kwargs
- monta lista de argv
- delega ao `runner.run` (shell=False)
- tenta parsear saída estruturada quando aplicável
- retorna payload padronizado via `parser.raw_payload`
"""
