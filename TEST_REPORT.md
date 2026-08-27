# TEST_REPORT — auth-service

Data: 05/08/2026

| Módulo | Classe/componente | Cenários cobertos | Testes | Aprovados | Falhas | Linhas | Branches | Pendências |
|---|---|---|---:|---:|---:|---:|---:|---|
| auth-service | serviço principal e bootstrap | cadastro normalizado, e-mail duplicado, login válido, login inválido/inativo e troca de senha | 6 | 6 | 0 | 68.1% | 75% | controllers, segurança, repository/Testcontainers, contratos e regras especializadas |

## Resultado

- Maven/Surefire: aprovado.
- JaCoCo: relatório disponível em `target/site/jacoco/index.html`.
- Meta de 85%: ainda não atingida; não foi aplicada exclusão artificial.
- O teste de bootstrap preexistente foi preservado.
