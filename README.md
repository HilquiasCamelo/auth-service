# auth-service

Serviço independente de identidade e acesso do BarberFlow.

## Recursos implementados

Cadastro, login, logout, rotação de refresh token, troca de senha, JWT RSA, JWKS, BCrypt com custo 12, roles, sessões e revogação. O modelo está preparado para confirmação de email/telefone, recuperação de senha, MFA e provedores OAuth (Google, Apple e Facebook).

O refresh token nunca é persistido em texto puro: somente SHA-256. A chave RSA desta primeira versão é recriada no boot; produção deve fornecê-la por KMS/Vault para preservar sessões entre réplicas.

## Executar

```bash
./mvnw clean verify
docker compose up --build
```

- API: `http://localhost:8081/api/v1/auth`
- JWKS: `http://localhost:8081/.well-known/jwks.json`
- Swagger: `http://localhost:8081/swagger-ui.html`
- Health: `http://localhost:8081/actuator/health`

Variáveis: `DB_URL`, `DB_USER`, `DB_PASSWORD`, `REDIS_HOST`, `RABBIT_HOST`, `ACCESS_TOKEN_TTL`, `REFRESH_TOKEN_TTL`.
