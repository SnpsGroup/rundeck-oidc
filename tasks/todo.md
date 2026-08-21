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
- [ ] Executar a linha de base de autenticação com Java 17 (bloqueado localmente: npm `E401` ao instalar dependências de UI).
- [ ] Migrar o registry npm do UI Trellis ao ProGet (bloqueado: feed não contém `commander@10.0.1`).
- [x] Criar o módulo `grails-rundeck-oidc` desabilitado por padrão, com teste de caracterização.
- [ ] Implementar e verificar a configuração OIDC tipada e fail-fast.
- [ ] Implementar fluxos OIDC, sessões, logout, observabilidade, testes Keycloak e CI conforme o plano.

## Review de execução

- Em 2026-08-20, o fork foi criado e renomeado para `SnpsGroup/rundeck-oidc`; não foram copiados segredos.
- O remoto `upstream` tem push desabilitado; `origin` aponta exclusivamente ao fork.
- O scaffold OIDC foi compilado com o `rundeckapp`; seu teste de opt-in explícito passou.
- O baseline completo de `rundeckapp:test` passa pelos gates de Java e Node 24.18.0, mas continua bloqueado pelo npm `E401` ao instalar dependências de UI.
- A autenticação ProGet funciona, mas a migração do lockfile não foi aceita: `commander@10.0.1` retorna `404` no feed interno. As mudanças de configuração e lockfile foram revertidas.
