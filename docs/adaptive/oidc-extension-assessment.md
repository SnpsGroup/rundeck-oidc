# Avaliacao de extensao OIDC - Rundeck OSS 6.1.0

## Escopo e linha de base

- Fonte analisada: tag upstream `v6.1.0` (`660dce23aca2697e16e4590c5d84e3f70c5a2632`).
- Runtime alvo: Rundeck OSS 6.1.0 em `ops01`.
- Esta analise nao altera o codigo de autenticacao nem a configuracao do ambiente.

## Conclusao

O Rundeck OSS 6.1.0 nao possui cliente OIDC/OAuth2 nativo nem um SPI de plugin para autenticacao. A integracao SSO suportada pelo OSS e a pre-autenticacao por proxy confiavel, usando headers de identidade e grupos.

Um fork com OIDC no processo e tecnicamente viavel, mas deve permanecer pequeno, isolado e com testes de seguranca obrigatorios. A alternativa com menor custo de atualizacao e manter o WAR/imagem upstream sem alteracoes e usar um proxy OIDC que alimente a pre-autenticacao existente.

## Pontos de extensao confirmados

### Caminho OSS existente

- Filtros, provedores e ordem da cadeia: `rundeckapp/grails-app/init/rundeckapp/BootStrap.groovy`.
- Beans de seguranca: `rundeckapp/grails-app/conf/spring/resources.groovy`.
- Regras de URL, formulario, logout e cadeia Spring Security: `rundeckapp/grails-app/conf/application.groovy`.
- Propriedades de pre-autenticacao: `rundeckapp/grails-app/conf/application.yml`.
- Pre-auth por header: `rundeckapp/src/main/groovy/org/rundeck/security/RundeckPreauthenticationRequestHeaderFilter.groovy`.
- Conversao de authorities em grupos Rundeck: `rundeckapp/grails-app/controllers/rundeck/interceptors/SetUserInterceptor.groovy`.

`SetUserInterceptor`, os modulos JAAS e o filtro pre-auth nao devem ser alterados pelo fork OIDC. O fluxo novo deve entregar um principal autenticado e roles explicitamente mapeadas para que os componentes existentes continuem aplicando ACLs e auditoria.

## Superficie minima do fork OIDC

1. Adicionar dependencias OAuth2 Client e JOSE no `rundeckapp/build.gradle`, usando as versoes gerenciadas pelo BOM existente.
2. Adicionar configuracao feature-gated para issuer, registration, redirect URI, claim de identidade e claim de grupos permitidos em `application.yml`.
3. Liberar somente os endpoints de inicio e callback OIDC em `application.groovy`:
   - `/oauth2/authorization/<registration>`
   - `/login/oauth2/code/<registration>`
4. Registrar repositorio de client, filtros de redirect/callback e handlers em `resources.groovy` e `BootStrap.groovy`.
5. Criar classes isoladas sob `org.rundeck.security.oidc` para:
   - validacao de identidade e claims;
   - mapeamento allow-list de grupos para roles Rundeck;
   - sucesso/falha de login;
   - logout local e RP-initiated logout, se aprovado.
6. Exibir opcionalmente o botao de login OIDC em `grails-app/views/user/login.gsp`.

Nao devem ser aceitas authorities genericas como `SCOPE_*` ou `OIDC_USER` como roles Rundeck. Apenas grupos do claim configurado e explicitamente permitidos podem virar roles.

## Controles obrigatorios

- Authorization Code com PKCE, `state` e `nonce`.
- Validar issuer exato, discovery HTTPS, JWKS, assinatura/algoritmo, `aud`, `azp`, `exp` e `nbf`.
- Usar `sub` como identificador persistente por padrao; email e display name nao sao identificadores estaveis.
- Exigir ao menos uma role mapeada; ausencia de grupo permitido deve negar acesso.
- Manter segredos e valores especificos do IdP fora do Git.
- Tratar tokens de API Rundeck como mecanismo separado: login OIDC nao os cria, revoga ou valida automaticamente.
- Para o modo proxy/pre-auth, permitir acesso ao Rundeck apenas pelo proxy confiavel, remover headers de identidade recebidos do cliente e preferir mTLS proxy-to-Rundeck.

## Estrategia de atualizacao

1. Manter a tag upstream de producao como base imutavel (`v6.1.0`).
2. Criar uma serie curta e ordenada de commits em `adaptive/oidc/6.1.x`:
   - dependencias e configuracao;
   - filtros e mapeamento;
   - UI/logout;
   - testes.
3. Para cada nova tag upstream, criar branch nova a partir dela e fazer cherry-pick da serie. Nao manter uma branch de merge de longa duracao.
4. Revisar obrigatoriamente o diff upstream nos arquivos `BootStrap.groovy`, `resources.groovy`, `application.groovy`, `rundeckapp/build.gradle`, `build.gradle` e `gradle.properties`.
5. Publicar tags internas imutaveis sem o prefixo `v`, por exemplo `adaptive-6.1.0-oidc.1`, para evitar os gatilhos de release upstream.
6. Promover o mesmo digest de imagem entre teste e producao; reter o digest anterior para rollback.

Quando um fork publico for criado, `origin` deve apontar para ele e `upstream` para `https://github.com/rundeck/rundeck.git`. O clone local atual mantem somente `origin` apontando ao upstream porque ainda nao existe um destino de fork definido.

## Gates de qualidade antes de promover

- Testes unitarios das classes OIDC e dos testes pre-auth existentes.
- `./gradlew check` e build da imagem/artefato correspondente.
- Ambiente efemero com Keycloak cobrindo login valido, PKCE/state/nonce invalidos, issuer/audience invalidos, token expirado, rotacao JWKS, mapeamento e negacao de grupos, logout e acesso a API.
- Teste que confirme que um cliente nao consegue ignorar proxy ou forjar headers de identidade.
- SBOM, scan de dependencias Java 17, scan de imagem e assinatura do artefato/digest como gates bloqueantes.

## Risco de manutencao observado

Entre `v6.1.0` e o `main` atual, os principais arquivos de configuracao/autenticacao acima nao mudaram. O risco de rebase e baixo no estado atual, mas `BootStrap.groovy`, `resources.groovy`, `application.groovy` e os arquivos Gradle continuam sendo hotspots devido a ordem de filtros e atualizacoes de dependencias.

## Proximo passo tecnico proposto

Criar um spike isolado contra um Keycloak efemero, sem alterar o runtime: uma implementacao minima de redirect/callback e teste end-to-end de claim para role. O resultado deve decidir se o custo de operar o fork e aceitavel em comparacao com o proxy OIDC + pre-auth.
