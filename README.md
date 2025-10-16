# Corretor de XML TISS/ANS (Web, Free-Friendly)
Aplicação Flask para correção de caracteres malformados em XMLs de faturamento (TISS/ANS) sem alterar estrutura/tags/namespaces.
## Deploy no Render (free)
1) Conecte o repo em render.com (New → Web Service)
2) Build: pip install -r requirements.txt
3) Start: gunicorn app:app --workers 2 --threads 4 --timeout 120 --bind 0.0.0.0:8080
4) Configure env vars (AUTH, STORAGE, S3/GCS) — veja .env.example
