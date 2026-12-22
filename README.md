# Projeto room-cleaner 🧹🤖🛠️🕹️

Um utilitário de terminal em Python para organizar ROMs baixadas antes de jogar na pasta do [RomM](https://github.com/rommapp/romm).

A ideia é simples: você aponta onde estão os arquivos soltos e onde fica o RomM. O script passa cada arquivo pelo ClamAV, depois consulta o hash no VirusTotal e identifica o console lendo o header do arquivo (não só a extensão). No fim, mostra um relatório e só move o que você confirmar.

## O que ele faz

- Salva os diretórios de entrada e do RomM no `config.json` na primeira execução.
- Escaneia a pasta em lote com `clamscan`.
- Detecta o console pelo header (NES, SNES, GBA, GB/GBC, N64, Mega Drive, Master System, NDS, PS1) e olha dentro de `.zip` em memória, sem extrair para o disco.
- Consulta o SHA-256 de cada arquivo na API pública do VirusTotal (só leitura, sem upload).
- Bloqueia arquivos infectados, suspeitos ou sem console reconhecido.
- Move o que foi aprovado para `{romm_dir}/roms/{plataforma}/` somente após confirmação e sem sobrescrever arquivos existentes.

## Requisitos

- Python 3.10+
- ClamAV instalado e com assinaturas atualizadas (`sudo apt install clamav && sudo freshclam`)
- Chave de API gratuita do VirusTotal (opcional; se não definir, essa etapa é pulada)

## Como rodar

Exporte sua chave do VirusTotal na sessão do terminal (não fica salva no projeto):

```bash
export VT_API_KEY="sua_chave_aqui"
python main.py
```
Na primeira vez, ele pergunta os dois caminhos e salva no config.json.

## Limitações e Avisos
- O ClamAv não foi feito para analisar ROMs de videogame; ele pega malware genérico, mas não substitui a verificação de header. Por isso o detector de console existe. 
- A API pública do VírusTotal tem limite de 4 requisições por minuto. O Script já espaça as consultas, então lotes grandes levam alguns minutos. 
- `unknown` no VírusTotal (hash que não está na base) não é bloqueado automaticamente, só gera aviso. 
- O Script nunca move nada sozinho. Ele mostra o relatório e espera sua confirmação. 
- Falsos positivos acontecem. Se uma ROM for bloqueada indevidamente, confira o relatório antes de forçar qualquer coisa. 

## Estrutura
```
rom-cleaner/
├── config.py      # salva e lê os caminhos
├── detector.py    # detecção de console por header/magic bytes
├── scanner.py     # chamada em lote ao clamscan
├── virustotal.py  # consulta por SHA-256 com rate limit
├── mover.py       # movimentação segura para a estrutura do RomM
└── main.py        # junta tudo com relatório e confirmação
```

## Aviso
Use apenas com arquivos que você tem o direito de possuir. O projeto não inventiva pirataria e só automatiza a verificação e organização local dos seus próprios arquivos. 

