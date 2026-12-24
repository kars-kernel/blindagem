# blindagem 🛡️

> Auditor de hardening somente leitura para servidores Linux: verificações inspiradas no CIS, nota de 0 a 100, relatório HTML e um playbook Ansible para corrigir o que estiver errado.

![CI](https://github.com/kars-kernel/blindagem/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Ansible](https://img.shields.io/badge/remediation-Ansible-EE0000)
![License](https://img.shields.io/badge/license-MIT-green)

[Read in English](README.md)

## Por que existe

A maioria das invasões de servidor começa com uma configuração banal: login de root por SSH,
política de senha fraca, um serviço esquecido no ar, `/etc/shadow` legível por qualquer um.
O blindagem encontra isso em segundos, explica o que um atacante faria com cada falha e gera
a correção — sem alterar nada por conta própria.

## Uso rápido

```bash
pipx install git+https://github.com/kars-kernel/blindagem
sudo blindagem audit --html relatorio.html
blindagem fix -o fix.yml && ansible-playbook -i meuservidor, fix.yml --check --diff
```

Ou copie um arquivo só para o servidor: baixe o `blindagem.pyz` da última release e rode
`sudo python3 blindagem.pyz audit`. Sem pip, sem virtualenv, sem instalar nada na máquina.

## O que faz

- **29 verificações** em SSH, contas, permissões, rede, kernel, atualizações, serviços e
  opções de montagem — a lista está em [docs/checks.md](docs/checks.md).
- **Nota acompanhada da cobertura**, para que 95 com 3 verificações avaliadas não se passe
  por servidor seguro.
- **`explain <id>`** para cada verificação: o que olha, por que importa, como corrigir.
- **Relatório HTML autocontido** — um arquivo, sem rede, abre em qualquer lugar.
- **`fix -o fix.yml`** monta um playbook Ansible só com o que falhou, com tags por categoria
  e, exceto em SSH, por verificação, e proteções que se recusam a trancar você para fora.
- **`--root /mnt/imagem`** audita uma imagem montada ou um backup, offline.
- **`--fail-under 70`** sai com código diferente de zero, para usar como etapa de pipeline.
- **`--compare antigo.json`** mostra o que melhorou e o que piorou desde a última execução.

## Comandos

| Comando | O que faz |
|---|---|
| `blindagem audit` | Audita o sistema e mostra a tabela. Não altera nada. |
| `blindagem audit --json -o r.json` | Relatório em JSON (formato em `docs/report-format.md`). |
| `blindagem audit --html r.html` | Relatório HTML autocontido. |
| `blindagem list-checks` | Lista todas as verificações. |
| `blindagem explain ssh.root_login` | Explica uma verificação em detalhe. |
| `blindagem fix -o fix.yml` | Gera o playbook Ansible das falhas encontradas. |
| `blindagem fix --skip ssh.x11_forwarding` | Escolhe as correções (`--only`, `--skip`, `--category`). |

## Antes e depois

Números de `bash tests/e2e/run.sh` no container fraco de teste, em 24/12/2026, com 17 de 29
checks avaliados (o perfil `container` pula o que não se aplica ali):

| Etapa | Nota | Checks falhando |
|---|---|---|
| Antes | 49 | 10 |
| Depois do playbook | 49 | 1 |
| Depois de também remover à mão a conta extra com UID 0 | 100 | 0 |

A nota continua em 49 depois do playbook porque um check crítico falhando a limita a esse
valor, e o playbook nunca apaga contas. Os números variam com as atualizações pendentes na
imagem base, que o playbook só instala quando pedido (`--tags updates.pending`).

## Aplicando as correções

Antes, abra uma segunda sessão SSH no servidor e deixe-a aberta até conferir que você ainda
consegue entrar.

```bash
ansible-playbook -i meuservidor, -u alice fix.yml --check --diff
ansible-playbook -i meuservidor, -u alice fix.yml
```

`alice` precisa ser um usuário comum que entra com chave SSH e tem sudo. Quando o playbook vai
desativar o login de root ou por senha, ou ligar o firewall, ele primeiro entra de novo usando só
a chave. Se funcionar, você não depende do que ele vai fechar. Se você conectar como root, com
senha ou sem SSH, ele para antes de alterar qualquer coisa. Use a sua chave pessoal e permanente,
do lugar de onde você administra o servidor: é isso que fica provado. Com acesso de console dá
para pular essa checagem: `-e blindagem_allow_lockout=true`.

As correções de SSH são uma tarefa só, que roda no servidor:

1. Testa os valores novos com `sshd -T -o ...`, sem gravar nada.
2. Grava `/etc/ssh/sshd_config.d/00-blindagem.conf` e confere o que o sshd usaria com todos os
   arquivos no lugar.
3. Reinicia o sshd e confere se um daemon novo assumiu.

Se o passo 2 ou 3 falhar, esse arquivo volta ao que era, mesmo que a conexão caia no meio. É o
único arquivo que esses passos alteram. A correção de `ssh.config_perms` não faz parte disso: é
outra tarefa, que roda antes, e as permissões que ela ajusta em `sshd_config` e `sshd_config.d`
ficam mesmo se o resto falhar.

Ele se recusa a começar quando:

- algum arquivo de `/etc/ssh` mudou depois que o sshd iniciou. O reinício ativaria essa mudança
  também, então reinicie o sshd você mesmo e confira se ainda consegue entrar. Só a data de
  modificação é comparada: um arquivo que mantém uma data antiga (`cp -p`, `rsync -a`) passa
  despercebido;
- há mais de um sshd rodando. Muitas conexões chegando no mesmo instante podem parecer isso: rode
  de novo;
- o login exige um segundo fator por keyboard-interactive. Deixe `ssh.password_auth` de fora, com
  `--skip`, para aplicar o resto.

`--check` só cobre o passo 1: se outro arquivo vence o novo, isso só aparece na execução real. As
correções de SSH não podem ser escolhidas com `--tags ssh.root_login`; escolha ao gerar o
playbook. `--tags ssh` funciona.

O que não está coberto:

- A conexão prova que você entra agora, de onde está. Chave com `from=` ou `expiry-time=`,
  certificado de curta duração e chave de conta de automação também passam, assim como uma conta
  que expira amanhã.
- O playbook entra de novo depois do reinício. Se só isso falhar, as mudanças ficam: use a sessão
  que está aberta para apagar o `00-blindagem.conf` e reiniciar o sshd. Portas fechadas no
  firewall também não são desfeitas.
- Se nenhum sshd voltar, o playbook avisa: "NO SSHD IS RUNNING". Com a multiplexação do SSH e o
  pipelining desligados, o Ansible precisa de uma conexão nova para entregar essa mensagem, e só
  aparece `UNREACHABLE`. Por padrão a multiplexação fica ligada.
- Opções na linha de comando do sshd (`sshd -o ...`) vencem qualquer arquivo, e nem a auditoria
  nem o playbook as enxergam. Mudanças em arquivos incluídos de fora de `/etc/ssh` passam
  despercebidas.
- Blocos `Match` são conferidos para root e para a conta usada na conexão. Os outros são
  listados, não avaliados.
- Testado com script de init (Debian) e com systemd, como serviço e por socket (Ubuntu 24.04). No
  AlmaLinux 9, só sem o reinício.

## Como está organizado

```mermaid
flowchart LR
    H[camada Host<br/>arquivos + comandos] --> C[plugins em checks/]
    C --> R[runner]
    R --> S[nota]
    S --> O[tabela / JSON / HTML]
    R --> F[remediation]
    F --> P[playbook Ansible]
```

Nenhuma verificação lê arquivo ou roda comando por conta própria: tudo passa pelo `Host`, que
tem um `root` configurável. É isso que permite testar contra um rootfs falso dentro do
repositório (a suíte inteira roda em menos de um segundo, sem container e sem root) e auditar
imagens offline com `--root`.

Detalhes em [docs/architecture.md](docs/architecture.md).

## Decisões técnicas

- **Auditoria somente leitura.** A correção é um artefato separado, que o administrador revisa
  antes de aplicar. É o que torna a ferramenta segura para rodar em produção no meio do dia.
- **Uma camada `Host` para tudo.** Testes rápidos e auditoria offline saem de graça.
- **Resultados honestos.** `skip` e `error` ficam fora da nota e aparecem como cobertura, em
  vez de contar como aprovado. Qualquer falha `critical` limita a nota a 49: uma conta sem
  senha anula o resto.
- **Exceções continuam visíveis.** Uma exceção no `blindagem.yaml` conta como aprovada na
  nota, mas aparece no relatório com a justificativa. Nada some.
- **Provar o acesso, não prever.** Se uma conta consegue entrar depende de dezenas de opções. Em
  vez de ler todas, o playbook entra do jeito que você vai precisar entrar depois.

## Status das verificações

| Status | Significado |
|---|---|
| `pass` | Verificado, está correto. |
| `fail` | Verificado, está errado. |
| `warn` | Verificado, defensável em alguns cenários. Custa metade de uma falha. |
| `skip` | Não se aplica aqui (firewalld no Debian, systemd em container). |
| `error` | Não deu para verificar (sem root, arquivo ilegível, comando ausente). |

## Configuração

```yaml
# blindagem.yaml
profile: server            # server | workstation | container
exceptions:
  net.ip_forward: este host roda containers, então precisa encaminhar pacotes
```

Modelo completo em [blindagem.yaml.example](blindagem.yaml.example).

## Testes

```bash
pytest -m "not docker and not pyz"    # unitários com rootfs falso, ~1s
pytest -m pyz             # monta o blindagem.pyz e compara com o pacote
pytest -m docker          # audita e corrige containers reais (precisa de Docker e Ansible)
bash tests/e2e/run.sh     # audita -> aplica o playbook -> audita de novo, a nota tem que subir
```

## Avisos de segurança

- A auditoria lê; nunca altera o sistema auditado.
- Os relatórios citam o nome da conta ou do arquivo, nunca o hash da senha, a chave ou o
  conteúdo de um arquivo de configuração.
- O container fraco em `tests/docker/` é mal configurado de propósito. Serve para teste local
  e CI — nunca exponha na rede.
- Teste correção de SSH ou firewall primeiro numa máquina com acesso de console.

## Licença

MIT
