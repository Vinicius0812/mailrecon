# MailRecon

[English version](READMEeng.md)

O MailRecon é um programa que **ajuda a conferir um endereço de e-mail ou um nome de usuário** usando apenas informações públicas. Ele responde, em português simples, perguntas como:

- O e-mail está escrito corretamente?
- O domínio (a parte depois do `@`, como `gmail.com`) existe e recebe e-mails?
- Esse e-mail aparece em vazamentos de dados conhecidos? *(opcional, precisa de uma chave do Have I Been Pwned)*
- Existe uma página pública com esse nome de usuário no GitHub, Telegram, Reddit, Gravatar e outros sites?

> **Importante:** o MailRecon mostra **pistas**, não certezas. Uma página com o mesmo nome de usuário pode ser de outra pessoa. Use somente com dados seus, fictícios ou com autorização de quem você está investigando. O programa nunca tenta fazer login, adivinhar senhas ou recuperar contas.

---

## Experimente sem enviar dados

O comando `mailrecon demo --output-dir demo-output` gera relatórios fictícios em JSON, Markdown e HTML. Não faz consultas nem reutiliza investigações salvas. `mailrecon sources` lista as fontes disponíveis sem abri-las. Para salvar um relatório interativo em arquivo, use `--html-out relatorio.html`; a opção não altera quais consultas o comando executa. O HTML mascara e-mails por padrão.

## Sumário

1. [Instalação passo a passo (Windows)](#1-instalação-passo-a-passo-windows)
2. [Instalação no Linux ou macOS](#2-instalação-no-linux-ou-macos)
3. [Primeiro uso: o menu guiado](#3-primeiro-uso-o-menu-guiado)
4. [Exemplos de comandos](#4-exemplos-de-comandos)
5. [Como ler o resultado](#5-como-ler-o-resultado)
6. [Sites verificados e precisão](#6-sites-verificados-e-precisão)
7. [Consulta de vazamentos (HIBP)](#7-consulta-de-vazamentos-hibp)
8. [Problemas comuns](#8-problemas-comuns)
9. [Privacidade e uso responsável](#9-privacidade-e-uso-responsável)
10. [Para desenvolvedores](#10-para-desenvolvedores)

---

## 1. Instalação passo a passo (Windows)

Você só precisa fazer isso **uma vez**.

### Passo 1: instalar o Python

1. Acesse <https://www.python.org/downloads/> e clique em **Download Python** (versão 3.11 ou mais nova).
2. Abra o instalador baixado.
3. **Marque a caixa "Add python.exe to PATH"** na primeira tela. Isso é essencial.
4. Clique em **Install Now** e aguarde terminar.

### Passo 2: baixar o MailRecon

- **Jeito mais fácil:** nesta página do GitHub, clique no botão verde **Code** e depois em **Download ZIP**. Extraia o arquivo em uma pasta fácil de achar, por exemplo `Documentos\mailrecon`.
- **Se você usa Git:** `git clone https://github.com/Vinicius0812/mailrecon.git`

### Passo 3: abrir o terminal na pasta

1. Abra a pasta `mailrecon` no Explorador de Arquivos.
2. Clique na barra de endereço lá em cima, apague o que estiver escrito, digite `powershell` e aperte **Enter**. Uma janela azul ou preta vai abrir, já dentro da pasta certa.

### Passo 4: instalar o programa

Copie e cole estes dois comandos, um de cada vez, apertando **Enter** depois de cada um:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
```

O segundo comando baixa o que o programa precisa e pode levar um ou dois minutos.

### Passo 5: abrir o MailRecon

```powershell
.\.venv\Scripts\mailrecon.exe
```

Pronto! O menu guiado vai aparecer (veja a seção 3). Nas próximas vezes, basta repetir os **passos 3 e 5**.

---

## 2. Instalação no Linux ou macOS

Abra o Terminal e rode:

```bash
git clone https://github.com/Vinicius0812/mailrecon.git
cd mailrecon
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
mailrecon
```

Nas próximas vezes: entre na pasta (`cd mailrecon`), rode `source .venv/bin/activate` e depois `mailrecon`.

---

## 3. Primeiro uso: o menu guiado

Ao digitar só `mailrecon` (ou `.\.venv\Scripts\mailrecon.exe` no Windows), aparece um menu:

```text
MailRecon - verificação de e-mails para todos
Escolha o que deseja fazer digitando o número e apertando Enter.

  [1] Verificar um e-mail (formato, domínio e vazamentos conhecidos)
  [2] Investigação guiada (nome, e-mail, usuário...) passo a passo
  [3] Repetir a última investigação
  [4] Mostrar todos os comandos e opções (avançado)
  [0] Sair
```

- **Opção 1:** digite o e-mail e veja o resultado. O programa pergunta se você quer salvar um relatório para abrir depois.
- **Opção 2:** responda às perguntas (nome, e-mail, nome de usuário...). Deixe em branco o que não souber e aperte Enter. No final, responda `s` para verificar perfis em sites públicos.

Não precisa decorar nenhum comando para usar o menu.

---

## 4. Exemplos de comandos

Se preferir digitar o comando direto (mais rápido depois que você se acostuma). No Windows sem ativar o ambiente, troque `mailrecon` por `.\.venv\Scripts\mailrecon.exe`.

Verificar um e-mail, sem consultar vazamentos:

```bash
mailrecon analyze pessoa@example.com --no-hibp
```

O mesmo, no Windows:

```powershell
.\.venv\Scripts\mailrecon.exe analyze pessoa@example.com --no-hibp
```

Verificar e salvar um relatório que abre no navegador ou em qualquer editor de texto:

```bash
mailrecon analyze pessoa@example.com --no-hibp --md-out reports/analise.md
```

Procurar um nome de usuário em sites públicos:

```bash
mailrecon investigate --username pessoa --check-public-profiles --no-hibp
```

Investigação mais completa, com nome, e-mail e domínio, salvando relatórios:

```bash
mailrecon investigate --name "Pessoa Exemplo" --email pessoa@example.com --domain example.com --no-hibp --md-out reports/investigacao.md --json-out reports/investigacao.json
```

Perguntas passo a passo (igual à opção 2 do menu):

```bash
mailrecon interactive --no-hibp
```

Repetir a última investigação:

```bash
mailrecon rerun-last
```

Ver a ajuda e todos os comandos:

```bash
mailrecon --help
mailrecon analyze --help
```

Usar em inglês (o `--language` vem **antes** do comando):

```bash
mailrecon --language en analyze pessoa@example.com --no-hibp
mailrecon --language pt-br analyze pessoa@example.com --no-hibp --md-out reports/analysis-en.md --markdown-language en
```

> Os endereços `@example.com` são fictícios e servem só para teste.

---

## 5. Como ler o resultado

Todo resultado começa com um bloco **"Resultados em poucas palavras"** e outro **"O que fazer agora"**, escritos para quem não é da área de TI. Depois vêm os **detalhes técnicos**, que você pode ignorar se quiser.

Significado dos estados mais comuns dos perfis:

| O que aparece | O que significa |
| --- | --- |
| **uma página pública respondeu para esse nome** | O site tem uma página com esse nome de usuário. **Confira se é a mesma pessoa** (foto, cidade, links). |
| **perfil não encontrado** | O site informou que não existe ninguém com esse nome. |
| **não verificado automaticamente (exige login)** | Sites como Instagram, Facebook, LinkedIn, X e TikTok escondem perfis atrás de login. O link é mostrado para você abrir manualmente. |
| **a verificação foi bloqueada** | O site recusou a consulta (bloqueio ou excesso de consultas). Não dá para concluir nada; tente mais tarde. |
| **resultado inconclusivo** | A resposta do site não permite dizer se o perfil existe. |
| **nome de usuário não permitido na plataforma** | O site não aceita esse formato de nome (por exemplo, pontos no GitHub), então nem foi consultado. |

**Prioridade de revisão (0 a 100):** só ajuda a decidir o que olhar primeiro. **Não é** a chance de a pessoa ter sido encontrada.

---

## 6. Sites verificados e precisão

Inspirado na forma como o projeto [Mr. Holmes](https://github.com/Lucksi/Mr.Holmes) verifica nomes de usuário, o MailRecon tem uma **regra própria para cada site**, porque olhar só o "código de resposta" da página gera muitos falsos positivos (vários sites respondem "OK" mesmo para quem não existe):

- **Código de resposta** (GitHub, Codeberg, DEV, Docker Hub, Keybase, Lichess, Bluesky, Gravatar): página inexistente retorna erro 404.
- **Mensagem na página ou API pública** (GitLab, Telegram, Reddit, Chess.com, Duolingo): o programa procura o texto de "não encontrado" que o próprio site mostra.
- **Somente link manual** (LinkedIn, Instagram, Facebook, X, TikTok): exigem login, então qualquer resposta automática seria um chute.

Outras proteções contra resultados errados:

- **Teste de controle:** antes de confiar em um "encontrado", o programa consulta um nome aleatório que certamente não existe. Se o site também "encontrar" esse nome, o resultado é marcado como inconclusivo.
- **Formato de nome por site:** nomes que o site não aceita são descartados sem consulta.
- **Gravatar pelo e-mail:** para e-mails informados por você, o programa consulta o Gravatar usando um código (hash) do próprio e-mail. Esse é o único sinal ligado diretamente ao e-mail, e não apenas a um nome parecido. O e-mail em si não é enviado.
- **Navegador realista:** as consultas se identificam como um navegador comum, evitando bloqueios automáticos.

Os sites mudam com o tempo e uma regra pode deixar de funcionar. As regras ficam em `src/mailrecon/core/site_catalog.py` e são fáceis de ajustar.

---

## 7. Consulta de vazamentos (HIBP)

A verificação de vazamentos usa o serviço [Have I Been Pwned](https://haveibeenpwned.com/API/Key), que exige uma **chave paga**. Sem chave, o resto do programa funciona normalmente e o resultado diz que a consulta de vazamentos não foi feita.

Se você tiver uma chave:

1. Na pasta do MailRecon, copie o arquivo `.env.example` e renomeie a cópia para `.env`.
2. Abra o `.env` no Bloco de Notas e preencha: `HIBP_API_KEY=sua_chave_aqui`.
3. Salve. Pronto, o programa passa a consultar vazamentos.

Para não consultar vazamentos em um comando específico, use `--no-hibp`.

---

## 8. Problemas comuns

| Problema | Solução |
| --- | --- |
| `py` ou `python` "não é reconhecido" | Reinstale o Python marcando **"Add python.exe to PATH"**. Feche e abra o PowerShell de novo. |
| `mailrecon` "não é reconhecido" | No Windows, use o caminho completo `.\.venv\Scripts\mailrecon.exe` dentro da pasta do projeto. No Linux/macOS, rode antes `source .venv/bin/activate`. |
| "a execução de scripts foi desabilitada" | Você não precisa ativar o ambiente: use `.\.venv\Scripts\mailrecon.exe` diretamente. |
| Muitos perfis "bloqueados" | O site limitou as consultas. Espere alguns minutos e tente de novo. |
| Acentos estranhos no terminal | Use o Windows Terminal ou PowerShell 7. |
| Quero o resultado em inglês | Coloque `--language en` logo depois de `mailrecon`. |

---

## 9. Privacidade e uso responsável

- Use apenas com dados **seus, fictícios ou com autorização expressa**.
- O MailRecon **não** faz login, não testa senhas, não usa recuperação de conta e não consulta servidores de e-mail de terceiros (SMTP).
- Na tela e nos relatórios Markdown, os e-mails aparecem mascarados (`p****a@example.com`). Use `--reveal-emails` para mostrar completos.
- **Os arquivos JSON e o arquivo de refinamento (`.mailrecon-temp/`) guardam os dados completos.** Não publique esses arquivos nem relatórios de pessoas reais.

---

## 10. Para desenvolvedores

<details>
<summary>Detalhes técnicos, arquitetura, testes e laboratórios</summary>

### Instalação de desenvolvimento

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\ruff.exe check src tests
.\.venv\Scripts\python.exe -m pytest -q --cov
```

```bash
python -m pip install -e '.[dev]'
ruff check src tests
python -m pytest -q --cov
```

O programa também roda com `python -m mailrecon`. O GitHub Actions executa lint e testes com cobertura mínima de 85% em Linux e Windows (Python 3.11 a 3.14). Os testes usam respostas simuladas e não consultam pessoas ou serviços reais.

### Arquitetura

```text
src/mailrecon/
  cli/          comandos, menu, perguntas e idioma
  core/         modelos, catálogos de texto, regras por site, validação, configuração e segurança
  services/     investigação, DNS, HIBP, perfis, refinamento e SMTP de laboratório
  reporting/    terminal e exportação JSON/Markdown
tests/          testes isolados e regressões
```

### Confiança e proveniência

Cada candidato guarda a origem principal em `source` (`seed_email`, `provided_candidate`, `username_domain_inference`, `name_domain_inference`) e todas as origens em `sources`. Entradas diretas têm confiança `medium`; inferências, `low`. Página alcançável tem confiança média apenas no alcance HTTP, nunca na titularidade. `review_priority_score` é uma heurística de triagem com tetos conservadores (direto 70, explícito 60, usuário 45, nome 30, perfil alcançável 45, link manual 15). A correlação de identidade permanece zero sem evidência independente.

### Refinamento

O estado fica em `.mailrecon-temp/last-investigation-refinement.json`. Adicione URLs descartadas manualmente em `excluded_profile_urls` e rode `mailrecon rerun-last`.

### Laboratórios

Simulação de perfis, sem acessar sites:

```bash
mailrecon lab-admin --handle usuario_ficticio --scenario found --md-out reports/lab.md
mailrecon lab-admin --handle usuario_ficticio --scenario blocked
```

SMTP sem rede:

```bash
mailrecon lab-smtp-validate pessoa@lab.local --lab-domain lab.local --transport mock --no-network --check vrfy --md-out reports/smtp.md
```

SMTP com rede exige `MAILRECON_ENABLE_LAB_SMTP=1`, `--confirm-lab-only`, host e domínio explícitos e transporte `localhost` ou `private-lab`. Nunca use contra serviços públicos.

### Configuração (`.env`)

| Variável | Padrão | Uso |
| --- | --- | --- |
| `HIBP_API_KEY` | vazio | Consulta de vazamentos (opcional) |
| `MAILRECON_HTTP_TIMEOUT` | `10.0` | Tempo limite HTTP, em segundos |
| `MAILRECON_DNS_TIMEOUT` | `5.0` | Tempo limite DNS, em segundos |
| `MAILRECON_ENABLE_LAB_SMTP` | `0` | Habilita SMTP de laboratório com rede |
| `MAILRECON_LAB_SMTP_ALLOW_HOSTS` | vazio | Hosts permitidos do laboratório |
| `MAILRECON_LAB_SMTP_TIMEOUT` | `3.0` | Tempo limite SMTP, em segundos |

</details>
