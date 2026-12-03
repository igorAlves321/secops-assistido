# SecOps Assistido por IA (Custo Zero) — Equipe Mãos na Tech

[![CI](https://github.com/igorAlves321/secops-assistido/actions/workflows/ci.yml/badge.svg)](https://github.com/igorAlves321/secops-assistido/actions/workflows/ci.yml)

Pipeline de **monitoramento, detecção híbrida de anomalias e explicação via IA local** construído para a atividade oficial **Mãos na Tech (Solução 03)**. O mesmo núcleo de detecção (`secops_core`) roda em dois modos: local, para desenvolvimento e teste, e híbrido AWS, para portfólio e produção.

---

## 1. Problema Resolvido & Arquitetura

Equipes de operações e segurança (SecOps) recebem logs de auditoria demais para ler um a um, alertas sem contexto e, muitas vezes, dependem de SIEM pago e de APIs de LLM pagas. O SecOps Assistido junta regras, estatística e aprendizado de máquina para achar o que é suspeito e explica cada alerta em português simples, a custo zero.

![Arquitetura SecOps Assistido v2](docs/arquitetura-secops-v2.jpg)

### Modos

- **Modo A (local):** gerador de logs, detecção em Python (Z-Score, Isolation Forest, regras de CloudTrail e modelagem de log), explicação por templates Jinja2 e Ollama em Docker, persistência em SQLite, API FastAPI e dashboard Streamlit.
- **Modo B (híbrido AWS):** CloudWatch Logs e CloudTrail, EventBridge a cada 5 minutos, Lambda, SNS para alertas e DynamoDB (TTL de 14 dias), com a mesma API e o mesmo dashboard.

**Status:** o Modo A (local) está completo. Gerador, detecção, SQLite, explicação, API e dashboard funcionam de ponta a ponta, com testes (`make test`) e auditoria de acessibilidade (`make a11y`). O Modo B (AWS) ainda não foi começado.

### Arquitetura em 4 camadas (Modo A)

```
gerador ──> logs_simulados.jsonl ──> parser ──> detectores ──> pipeline ──> SQLite
                                                 │  regras CloudTrail          │
                                                 │  Z-Score (volume/hora)      ├──> API FastAPI ──> dashboard
                                                 └  Isolation Forest           │
                                              explicação: templates Jinja2 + Ollama (opcional)
```

1. **Origem** (`generator.py`): gera telemetria sintética estilo AWS CloudTrail, com tráfego normal e seis cenários de ataque plantados.
2. **Detecção híbrida** (`parser.py`, `detectors/`, `grouping.py`, `pipeline.py`, `merge.py`):
   - **Parser:** valida e normaliza cada evento (`LogEvent`); linha inválida é pulada com um aviso que diz o número dela.
   - **Regras determinísticas:** adulteração do log, escalada de privilégio, S3 público, uso do root, 5+ logins falhos seguidos e sucesso de IP externo.
   - **Estatística (Z-Score):** volume por usuário e hora.
   - **Machine Learning (Isolation Forest):** comportamento de cada evento.
   - **Fusão:** junta alertas do mesmo usuário com janelas que se sobrepõem (fica o mais grave e, no empate, o de maior score, com os detectores que concordaram; regras diferentes e ações diferentes da mesma regra nunca se apagam).
   - **Explicação** (`explain.py`, `llm.py`, `ollama.py`): todo alerta tem uma explicação por template Jinja2, na hora. Sob demanda, o Ollama acrescenta um resumo da atividade em volta do alerta; se ele falhar, vale o template.
3. **Persistência** (`db.py`): SQLite, que substitui os logs e alertas da execução anterior a cada execução.
4. **API & Dashboard** (`api.py`, `dashboard.py`): API FastAPI com Swagger em `/docs` e painel Streamlit.

### Limites que você precisa saber

- **Os dados são sintéticos.** O gerador planta as anomalias que as regras conhecem; recall e precisão de 100% nos testes provam o funcionamento do pipeline, não a detecção de ataques reais.
- **O Isolation Forest gera ruído** (cerca de 8 falsos positivos em 1.000 eventos, sempre `medium`). Todo alerta `high` dos testes é um incidente real; filtre por gravidade.
- **O resumo do Ollama não é confiável para dar veredito.** O modelo de 3B em CPU já chamou uma ação sensível às 3h de "uso normal". Por isso o prompt só pede a descrição da atividade, e o texto sai rotulado como "pode conter erros". O veredito vem das regras e dos templates.
- A primeira chamada ao Ollama pode passar de 90 s (carga do modelo); depois, de 20 a 35 s em CPU.

---

## 2. Guia Rápido de Execução Local (Custo Zero)

Docker Compose com a pasta do projeto montada nos containers, para hot reload do código. Python 3.13 e dependências gerenciadas com [uv](https://docs.astral.sh/uv/). Recomendado: WSL com Ubuntu e o projeto clonado dentro do Linux (`~/projetos`). Em pasta do Windows funciona, mas sem a cópia das bibliotecas para o editor.

### Passo 1: Subir o ambiente

```bash
./start.sh
```

Constrói a imagem, instala as dependências (a partir do `uv.lock`), sobe a API (<http://localhost:8080>) e o dashboard (<http://localhost:8501>), gera os logs simulados em `data/` e prepara o editor. Se alguma porta estiver ocupada, troque-a: `API_PORT=9000 DASHBOARD_PORT=9501 ./start.sh`. Pode ser repetido quando quiser: com o cache, só reconstrói o que mudou.

### Passo 2: Rodar a detecção

Gere os logs de novo, se quiser, e rode o pipeline pela API (`POST /run` em <http://localhost:8080/docs>):

```bash
make generate
```

### Passo 3: Consultar a API REST

Documentação interativa Swagger UI em <http://localhost:8080/docs>.

| Endpoint | O que faz |
|---|---|
| `POST /run` | lê `data/logs_simulados.jsonl`, roda os detectores e substitui logs e alertas; linhas inválidas são puladas e contadas em `linhas_ignoradas` |
| `GET /alerts`, `GET /alerts/{id}` | alertas, com filtros `severity`, `detector`, `user`, `rule`, `limit` e `offset` |
| `GET /alerts/{id}/logs` | logs do usuário em volta do alerta (os mesmos que o Ollama lê) |
| `GET /alerts/{id}/explanation` | explicação por template; `?ai=true` pede também o resumo do Ollama (20 a 90 s); `&refresh=true` pede um resumo novo |
| `GET /logs` | logs, com filtros `user`, `action`, `start`, `end`, `limit` e `offset` |
| `GET /metrics` | totais, quebras dos alertas por gravidade, detector e usuário, e eventos por hora (UTC) |

### Passo 4: Abrir o painel Streamlit

Abra <http://localhost:8501>.

### Passo 5 (Opcional): Ativar explicações com IA local via Ollama

Sem o Ollama o projeto funciona normalmente, com as explicações dos templates Jinja2. O Ollama fica no profile `llm` do compose, então `./start.sh` não o sobe nem baixa o modelo (cerca de 2 GB). Para ligá-lo, rode uma vez:

```bash
make llm
```

O modelo (`qwen2.5:3b`; `OLLAMA_MODEL=<nome> make llm` troca) fica guardado no volume `ollama`. Fora do Docker, o código procura um Ollama em `http://localhost:11434`; `OLLAMA_URL` e `OLLAMA_MODEL` trocam esses valores, e `OLLAMA_URL=` (vazio) desliga a IA.

### Passo 6: Executar a suíte de testes automatizados

```bash
make test
```

### Comandos úteis

`make help` lista tudo. Os principais:

| Comando | O que faz |
|---|---|
| `make up` / `make down` | sobe e derruba api e dashboard |
| `make logs` | acompanha os logs |
| `make editor` | atualiza a cópia das bibliotecas usada pelo editor |
| `make generate` | gera `data/logs_simulados.jsonl` com tráfego normal e anomalias marcadas |
| `make llm` | sobe o Ollama e baixa o modelo |
| `make a11y` | audita a acessibilidade do dashboard (WCAG 2.2 AA) num Chromium; baixa ~2 GB na primeira vez |
| `make test` / `make lint` / `make format` | pytest, ruff check e ruff format no container |
| `make add pkg=<nome>` | adiciona uma dependência e reconstrói a imagem |

### Editar o código no VS Code

O `start.sh` copia as bibliotecas da imagem para `.editor-packages/` (ignorada pelo Git, cerca de 540 MB) e o `.vscode/settings.json` aponta o Pylance para ela. Abrir a pasta no VS Code já dá autocompletar e nenhum import em vermelho, sem container e sem aviso. Em pastas do Windows (`C:\`, `D:\` ou `/mnt/...`) essa cópia é pulada, porque é muito lenta. Depois de mudar dependências, `make build` (ou `make add pkg=<nome>`) atualiza a cópia.

Para rodar testes e depurar pelo editor, use **Dev Containers: Reopen in Container** (`F1`): ele constrói a imagem se preciso e abre o editor dentro do container.

### Integração contínua

A cada push no `main` e em todo pull request, o GitHub Actions (`.github/workflows/ci.yml`) roda:

| Job | O que verifica |
|---|---|
| Lint | `ruff check` e `ruff format --check` |
| Testes | `pytest --cov`; falha se a cobertura ficar abaixo de 95% |
| Auditoria de dependências | `pip-audit` nas versões travadas no `uv.lock` |

O Dependabot (`.github/dependabot.yml`) abre, toda semana, pull requests com atualizações das dependências Python e das actions. Para ver a cobertura localmente: `uv run pytest --cov`.

---

## 3. Contribuição por Papel na Equipe (Mãos na Tech)

| Papel | Entregas Técnicas Construídas no Repositório |
| :--- | :--- |
| **Arquiteto de Solução / Tech Lead** | Núcleo `secops_core` em módulos pequenos, o mesmo para o Modo A e o Modo B ([diagrama](docs/arquitetura-secops-v2.jpg)); fluxo gerador → parser → detectores → fusão → SQLite em [`pipeline.py`](src/secops_core/pipeline.py); persistência em [`db.py`](src/secops_core/db.py) (WAL, índices, troca de logs e alertas numa transação só e migração de bancos antigos); caminhos de dados em [`config.py`](src/secops_core/config.py). |
| **Cloud Practitioner / SecOps Analyst** | Seis cenários de ataque plantados em [`generator.py`](src/secops_core/generator.py) (força bruta, adulteração do CloudTrail, escalada de privilégio, S3 público, uso do root e IP externo); regras de CloudTrail em [`detectors/rules.py`](src/secops_core/detectors/rules.py), registradas na lista `RULES`; fusão de alertas sobrepostos em [`merge.py`](src/secops_core/merge.py), sem perder regras distintas. |
| **Cientista de Dados** | Validação e normalização dos eventos em [`parser.py`](src/secops_core/parser.py); Z-Score do volume por usuário e hora em [`detectors/zscore.py`](src/secops_core/detectors/zscore.py); Isolation Forest sobre o comportamento de cada evento em [`detectors/iforest.py`](src/secops_core/detectors/iforest.py), com semente fixa para dar o mesmo resultado a cada execução. |
| **Backend Developer** | API FastAPI em [`api.py`](src/secops_core/api.py), com Swagger em `/docs`; explicação por templates Jinja2 em [`explain.py`](src/secops_core/explain.py) e [`templates/`](src/secops_core/templates); resumo do modelo local com volta ao template em [`llm.py`](src/secops_core/llm.py) e [`ollama.py`](src/secops_core/ollama.py). |
| **Infraestrutura / Frontend Developer** | Ambiente em Docker ([`Dockerfile`](Dockerfile), [`compose.yaml`](compose.yaml), [`Makefile`](Makefile), [`start.sh`](start.sh), [`.devcontainer/`](.devcontainer)); dashboard Streamlit em [`dashboard.py`](src/secops_core/dashboard.py), [`charts.py`](src/secops_core/charts.py) e [`api_client.py`](src/secops_core/api_client.py), auditado para WCAG 2.2 AA por [`scripts/a11y_audit.py`](scripts/a11y_audit.py); testes em [`tests/`](tests) e CI em [`.github/workflows/ci.yml`](.github/workflows/ci.yml). |

---

## 4. Checklist Oficial Mãos na Tech (Antes de Publicar a Solução)

- [x] **1. O problema que a solução resolve está claro e documentado?** Sim — times de segurança recebem logs de auditoria demais e alertas sem contexto; o SecOps Assistido detecta o que é suspeito e explica cada alerta em português simples, sem SIEM pago e sem API de LLM paga.
- [x] **2. As permissões seguem o princípio do menor privilégio?** Sim — no Modo A não há conta AWS, credencial nem papel de IAM: tudo roda na máquina. A API e o dashboard rodam nos containers com um usuário comum (`app`, uid 1000), não como root, e o `.env` fica fora do Git. No Modo B, cada Lambda terá um papel próprio só com as ações de que precisa.
- [x] **3. O custo estimado é zero (Free Tier / Local)?** Sim — R$ 0,00 / US$ 0,00 (Python, SQLite, scikit-learn, FastAPI, Streamlit, Jinja2 e Ollama rodam localmente; o GitHub Actions é gratuito para repositórios públicos). Nada fica ligado na nuvem: `make down` derruba todos os containers, inclusive o Ollama, e `docker compose --profile llm down -v` também apaga o volume do modelo (cerca de 2 GB).
- [x] **4. A contribuição de cada papel da equipe está registrada?** Sim — documentada na [Seção 3](#3-contribuição-por-papel-na-equipe-mãos-na-tech) deste README.
- [x] **5. Qualquer pessoa consegue reproduzir o projeto seguindo o README?** Sim — `./start.sh` sobe o ambiente e `make test` roda os testes automatizados, como descrito na [Seção 2](#2-guia-rápido-de-execução-local-custo-zero).

---

## Materiais Adicionais do Repositório

- **[Arquitetura SecOps Assistido v2](docs/arquitetura-secops-v2.jpg)**: diagrama da arquitetura dos Modos A e B.
