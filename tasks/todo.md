# Task: plano da extensão OIDC nativa

- [x] Confirmar baseline Rundeck OSS 6.1.0 e versões do framework.
- [x] Mapear pontos de composição de autenticação e autorização.
- [x] Definir arquitetura isolada com orçamento mínimo no core.
- [x] Definir funcionalidades OIDC, controles e critérios de aceitação.
- [x] Definir implementação, testes, CI, release, canary e rollback.
- [x] Salvar o plano em `docs/plans/2026-08-20-rundeck-native-oidc-extension.md`.

## Review

- O plano mantém a lógica nova em `grails-rundeck-oidc`.
- O patch funcional no core fica limitado a `settings.gradle`, `rundeckapp/build.gradle`, `application.groovy`, `application.yml` e `BootStrap.groovy`.
- JAAS, pre-auth, API tokens, ACLs, banco e `SetUserInterceptor` permanecem inalterados.
- A implementação iniciou com o módulo isolado; build e testes adicionais serão executados durante a execução do plano.

## Execução

- [x] Criar o fork `SnpsGroup/rundeck-oidc` e configurar `upstream` somente para fetch.
- [x] Criar a branch `adaptive/oidc/6.1.x` a partir de `v6.1.0`.
- [x] Executar a linha de base de autenticação com Java 17.
- [x] Migrar os registries npm de UI para o ProGet.
- [x] Criar o módulo `grails-rundeck-oidc` desabilitado por padrão, com teste de caracterização.
- [x] Implementar e verificar a configuração OIDC tipada e fail-fast.
- [ ] Implementar fluxos OIDC, sessões, logout, observabilidade, testes Keycloak e CI conforme o plano.

## Review de execução

- Em 2026-08-20, o fork foi criado e renomeado para `SnpsGroup/rundeck-oidc`; não foram copiados segredos.
- O remoto `upstream` tem push desabilitado; `origin` aponta exclusivamente ao fork.
- O scaffold OIDC foi compilado com o `rundeckapp`; seu teste de opt-in explícito passou.
- O baseline completo de `rundeckapp:test` passou em 16m11s, incluindo os três testes de autenticação caracterizados.
- Os lockfiles do UI Trellis (2.030 URLs) e do package manager legado (773 URLs) foram migrados para o ProGet, sem alterar versões ou integridades. Ambos instalaram e compilaram pelo feed interno.
- Os scripts `build:app:win32` e `build:library:win32` do UI Trellis passaram a usar sintaxe de `cmd.exe`; antes, ambos declaravam Windows mas usavam atribuição de variável POSIX.
- A configuração OIDC é ligada apenas quando o feature gate está ativo e rejeita no startup providers inseguros, modos conflitantes, algoritmos simétricos, endpoints não HTTPS, limites inválidos e arquivos de secret inseguros. Nenhum valor de secret é carregado ou persistido nesta etapa.
- O resolver de secrets, registrations discovered e repositório descartável de authorized clients foram implementados e testados. Tokens OAuth2 não serão mantidos pelo módulo; a injeção do repositório no filtro ocorrerá junto ao `OidcSecurityConfigurer` da Task 8.
- Em 2026-08-21, foi decidido que a authorization request aceita somente `max_age` derivado de `maximumAuthenticationAgeSeconds` e `acr_values` derivado de `requiredAcr`; não há passagem direta de parâmetros arbitrários por provider.
