# Star Ocean: The Second Story (PS1) — Tradução PT-BR (v0.9.1 Beta — Somente Disco 1)

> **Aviso importante:** Esta é uma **versão Beta parcial** que contempla **somente o Disco 1 (campanha completa do Planeta Expel)** + 100% dos menus, itens, especialidades, descrições e batalha. O **Disco 2 (Energy Nede)** ainda está em desenvolvimento e será lançado futuramente.

## Status Atual do Projeto

| Categoria | Traduzidas / Total | Progresso |
|---|---|---:|
| Novo Jogo, Opções, Bios e Memory Card (`File 14`) | 103 / 103 | **100,0%** |
| Batalha — Comandos, Golpes, Magias, Itens e IA (`File 1980`) | 1.260 / 1.260 | **100,0%** |
| Menus, Lojas, Itens e Especialidades (15 arquivos Type C) | 4.521 / 4.521 | **100,0%** |
| Descrições de Magias (`File 2271`) e Itens (`File 2272`) | 1.079 / 1.079 | **100,0%** |
| Mensagens Compartilhadas (`common_type_a.txt`) | 165 / 167 | **98,8%** |
| Diálogos da História — Disco 1 / Planeta Expel (`348 / 616` salas totais do jogo) | 13.463 / 21.782 | **100% do Disco 1** (61,8% do roteiro total) |
| **Total geral de textos únicos traduzidos** | **20.591 / 28.912** | **71,2%** |

## Destaques Técnicos (`SO2Tool.cs`)
- Descriptografia e reescrita da TOC do `SO2.BIN` (LBA 300..311) com realocação automática de arquivos na área livre ao final do disco (sem tocar nas FMVs).
- Compressor e descompressor bit-exato **tri-Ace SLZ0 / SLZ1 / SLZ2** com verificação de ida e volta.
- Cálculo completo de **EDC (CRC-32) e Reed-Solomon ECC (P+Q)** em setores Yellow Book MODE2/2352 Form 1.
- Injeção de **28 glifos acentuados PT-BR** na fonte VWF 12px (Type A, B, C e D) respeitando alinhamento nativo `ng % 4 == 0` do blitter PS1.
- **Patch nativo em ASM MIPS** nos overlays de campo (`File 2576` e `File 3100`) ajustando a máquina de estados de quebra de linha (*word-wrap*) para manter letras acentuadas PT-BR e hífens unidos dentro da palavra.
- Gerador e autoverificador integrado de patches **PPF 3.0**.

## Download e Como Aplicar

Baixe o patch na aba [**Releases**](https://github.com/zoomiebra/star-ocean-2-ptbr/releases) e consulte o arquivo [LEIAME.txt](LEIAME.txt).

### Verificação da Imagem Original (USA — `SCUS-94421`, MODE2/2352)

```text
Disco 1 original (556.320.912 bytes)
  CRC32: 473E2523
  MD5:   c560c795e534261f4a0df5c98099f905
  SHA-1: ccd092233b353d2aa7bb80ecdb2b76f456430b41

Disco 1 depois do patch (556.320.912 bytes)
  CRC32: 170C6074
  MD5:   962005a3efdef1eb1c22aa0a9ef08053
  SHA-1: 0f7d53673d971c61a5c189fc8583d78c2069d179
```

## Transparência — Uso de IA
Projeto dirigido, revisado e testado por **ZoomieBRA**, com auxílio de IA (**Google Antigravity / Gemini**) na engenharia reversa, criação das ferramentas (`SO2Tool.cs`), tradução em lotes e validação automatizada de tags, largura em pixels e integridade da imagem.

## Créditos e Aviso Legal
*Star Ocean: The Second Story* pertence à Square Enix / tri-Ace. Projeto sem fins lucrativos feito de fã para fã. **Nenhum arquivo do jogo original ou ISO é distribuído neste repositório.**
