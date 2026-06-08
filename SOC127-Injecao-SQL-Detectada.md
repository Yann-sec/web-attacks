# SOC127 - Injeção SQL Detectada (SQL Injection)

## 📋 Informações do Caso

| Campo | Valor |
|-------|-------|
| **EventID** | 235 |
| **Data do Evento** | 07 de Março, 2024, 12:51 PM |
| **Regra** | SOC127 - Injeção SQL Detectada |
| **Severidade** | Alta |
| **Tipo** | Ataque Web |
| **Status** | Verdadeiro Positivo |
| **Pontuação** | 100% |
| **Taxa de Sucesso do Playbook** | 100% |
| **Tempo de Investigação** | 5 Minutos |

---

## 🎯 Resumo do Alerta

O servidor `WebServer1000` foi alvo de um ataque de **Injeção SQL (SQL Injection)** originado do IP `118.194.247.28`. O ataque foi permitido (Device Action: Allowed) e teve **sucesso** (HTTP 200 OK).

---

## 🔍 Investigação Realizada

### 1. Análise do Alerta

| Campo | Valor |
|-------|-------|
| **IP de Origem** | `118.194.247.28` |
| **IP de Destino** | `172.16.20.12` |
| **Hostname de Destino** | `WebServer1000` |
| **URL da Requisição** | `GET /?douj=3034 AND 1=1 UNION ALL SELECT...` |
| **Status HTTP** | `200 865` (sucesso) |
| **Ação do Dispositivo** | `Permitido` |

### 2. Payload Decodificado
/?douj=3034 AND 1=1 UNION ALL SELECT 1,NULL,'<script>alert("XSS")</script>',table_name FROM information_schema.tables WHERE 2>1--/**/; EXEC xp_cmdshell('cat ../../../etc/passwd')#

text

### 3. Técnicas de Ataque Identificadas

| Técnica | Payload | Objetivo |
|---------|---------|----------|
| **Injeção SQL** | `AND 1=1` | Confirmar vulnerabilidade |
| **Consulta UNION** | `UNION ALL SELECT...` | Extrair dados de outras tabelas |
| **XSS** | `<script>alert("XSS")</script>` | Executar JavaScript no navegador |
| **Information Schema** | `FROM information_schema.tables` | Enumerar tabelas do banco de dados |
| **Execução Remota (RCE)** | `EXEC xp_cmdshell('cat ../../../etc/passwd')` | Executar comandos no servidor |

### 4. Log do Proxy Encontrado
118.194.247.28 - - [07/Mar/2024:12:53:09 +0000] "GET /index.php?id=1%29%20AND%202574%3DCAST%28%28CHR%28113%29%7C%7CCHR%28107%29%7C%7CCHR%28107%29%7C%7CCHR%28118%29%7C%7CCHR%28113%29%29%7C%7C%28SELECT%20%28CASE%20WHEN%20%282574%3D2574%29%20THEN%201%20ELSE%200%20END%29%29%3A%3Atext%7C%7C%28CHR%28113%29%7C%7CCHR%28112%29%7C%7CCHR%28122%29%7C%7CCHR%28106%29%7C%7CCHR%28113%29%29%20AS%20NUMERIC%29%20AND%20%289806%3D9806 HTTP/1.1" 200 865 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)"

text

### 5. Análise do User-Agent

| Campo | Valor | Significado |
|-------|-------|-------------|
| **User-Agent** | `sqlmap/1.7.2#stable` | Ferramenta automatizada de injeção SQL |
| **Ferramenta** | `sqlmap` | Ataque automatizado, não manual |

### 6. Códigos ASCII Decodificados

| CHR() | ASCII | Caractere |
|-------|-------|-----------|
| CHR(113) | 113 | `q` |
| CHR(107) | 107 | `k` |
| CHR(107) | 107 | `k` |
| CHR(118) | 118 | `v` |
| CHR(113) | 113 | `q` |

**String decodificada:** `qkkvq` (identificador do sqlmap)

---

## 📊 Respostas do Playbook

| Pergunta | Resposta |
|----------|----------|
| **Precisa de escalonamento para Tier 2?** | `Sim` |
| **O ataque foi bem-sucedido?** | `Sim` |
| **Qual é a direção do tráfego?** | `Internet → Rede da Empresa` |
| **É um teste planejado?** | `Não planejado` |
| **Qual é o tipo de ataque?** | `Injeção SQL` |
| **O tráfego é malicioso?** | `Sim` |

---

## 📊 Indicadores de Compromisso (IOCs)

| Tipo | Valor |
|------|-------|
| **Endereço IP** | `118.194.247.28` (Atacante) |
| **Endereço IP** | `172.16.20.12` (WebServer1000) |
| **Hostname** | `WebServer1000` |
| **URL** | `/index.php?id=` (Parâmetro vulnerável) |
| **User-Agent** | `sqlmap/1.7.2#stable` |
| **Ferramenta** | `sqlmap` |
| **Tipo de Ataque** | `Injeção SQL` |
| **Vulnerabilidade** | `CWE-89` |
| **Porta** | `80` (Destino) |
| **Status HTTP** | `200` (Sucesso) |
| **Fonte de Dados** | `Proxy` |

---

## 🛠️ Ações Realizadas

1. ✅ **IP de Origem Documentado** - `118.194.247.28` registrado para bloqueio
2. ✅ **IOCs Registrados** - Todos os indicadores documentados no caso
3. ✅ **Escalonamento para Tier 2** - Caso escalado para análise aprofundada

---

## 📝 Nota do Analista (Alert Note)
Caso encerrado como VERDADEIRO POSITIVO - Injeção SQL bem-sucedida.

RESUMO DAS DESCOBERTAS:

Origem do Ataque: 118.194.247.28 (Internet - China/Hong Kong)

Alvo do Ataque: WebServer1000 (172.16.20.12) - Servidor web interno

Ferramenta de Ataque: sqlmap/1.7.2#stable (framework automatizado)

Tipo de Ataque: Injeção SQL cega baseada em booleanos

Status HTTP: 200 OK (ataque bem-sucedido)

Tamanho da Resposta: 865 bytes (servidor retornou dados)

EVIDÊNCIAS COLETADAS:

Log do proxy confirma tráfego malicioso às 12:53:09

Payload contém ofuscação CHR() e injeção booleana

User-Agent identifica ferramenta sqlmap

Nenhuma evidência de teste de penetração planejado

Nenhum nome de produto BAS encontrado no hostname

AVALIAÇÃO DE IMPACTO:

Vulnerabilidade de injeção SQL existe no parâmetro /index.php?id=

Atacante conseguiu extrair dados do banco de dados

Servidor retornou 865 bytes de dados (potencial exfiltração)

Tentativa de xp_cmdshell indica capacidade de RCE se configurado

AÇÕES REALIZADAS:

IP de origem 118.194.247.28 documentado para bloqueio

IOCs registrados nos artefatos do caso

Caso escalado para Tier 2 para investigação adicional

RECOMENDAÇÕES PARA TIER 2:

Realizar análise forense no WebServer1000

Revisar logs do banco de dados para exfiltração de dados

Implementar consultas parametrizadas na aplicação web

Implementar regras de WAF para bloquear padrões de injeção SQL

Rotacionar quaisquer credenciais comprometidas

CONCLUSÃO:

Este é um VERDADEIRO POSITIVO - Crítico. Ataque de injeção SQL foi executado com sucesso contra servidor web interno usando ferramenta automatizada. Remediação imediata e revisão de código são necessárias.

Caso encerrado.

---

## 📈 Lições Aprendidas

1. **Prevenção de Injeção SQL**: Implementar consultas parametrizadas em todas as aplicações web
2. **Regras de WAF**: Configurar regras para bloquear padrões de injeção SQL
3. **Validação de Entrada**: Validar e sanitizar todas as entradas do usuário
4. **Menor Privilégio**: Aplicar princípio de menor privilégio para contas de banco de dados
5. **Monitoramento**: Monitorar logs em busca de padrões de ataque automatizados (sqlmap)

---

## 📅 Informações do Caso

| Campo | Valor |
|-------|-------|
| **Data do Alerta** | 07 de Março, 2024 |
| **Data da Análise** | 07 de Março, 2024 |
| **Tempo de Investigação** | 5 Minutos |
| **Pontuação** | 100% |
| **Taxa de Sucesso do Playbook** | 100% |
| **Analista** | Analista SOC |
| **Plataforma** | LetsDefend |

---

*Este documento foi criado como parte da investigação do alerta SOC127 no LetsDefend.*
