# Kostra hello world (A158)
`app.py` poslouchá na PORT (výchozí 8080). Workflow `clean-container-no-network` staví a spouští bez sítě a verdikt píše do anotace.
Zkouška, která má selhat: spustit workflow ručně s `dockerfile=probe_fail/Dockerfile.fail_demo` (pip install při startu) -> očekávané `START FAIL`.
