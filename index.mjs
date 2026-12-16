// Luminexus — robô do WhatsApp (migração 0074). Roda no GitHub Actions só quando há trabalho (o Worker do site dispara
// o workflow) e termina sozinho: não precisa de servidor ligado.
//   1. Pergunta ao banco o que fazer (whatsapp_robo_trabalho): PAREAR (gera o código para digitar no celular) ou ENVIAR.
//   2. Abre a sessão do número (da igreja ou de um ministério, 0238; chaves do Baileys guardadas no banco, criptografadas
//      com CHAVE_SESSAO). Cada número é um canal: sessão, fila, limites e aquecimento próprios.
//   3. ENVIAR: pega uma mensagem por vez (whatsapp_proximo — o banco aplica horário, limites e aquecimento), confere se o
//      número tem WhatsApp, mostra "digitando…", envia (com imagem, quando a fila traz uma: 0205), marca o resultado e
//      espera um intervalo aleatório. Para no fim
//      do lote; o próximo lote só começa depois da pausa (o Worker cuida disso). Recibos (entregue/lida) que chegarem
//      enquanto estiver conectado, inclusive atrasados de rodadas anteriores, vão para whatsapp_recibo.
//   4. Grupo de informativos (0243): quando a tela pede, grava a lista dos grupos em que o número está; mensagem para
//      grupo (jid @g.us) não passa pela conferência "tem WhatsApp", só confere se o número está no grupo e pode mandar.
//   5. Plano de leitura (0248): antes de conectar pergunta quais grupos ouvir (plano_leitura_capturar); enquanto conectado
//      junta as reações e as mensagens curtas desses grupos (as que ficaram esperando no WhatsApp chegam logo ao conectar)
//      e, no fim, manda tudo de uma vez ao banco, que decide quem leu qual dia. Texto cortado em 80 letras e não guardado.
// Nada pessoal no log (público: o repositório do robô é aberto de propósito): só ids e contagens.
// Variáveis: SUPABASE_URL, SUPABASE_ANON_KEY, SEGREDO_WHATSAPP, CHAVE_SESSAO (64 hex), TEMPO_MAX_MIN (padrão 15).
import { createCipheriv, createDecipheriv, createHash, randomBytes, randomInt } from 'node:crypto'
import makeWASocket, { BufferJSON, DisconnectReason, initAuthCreds, proto, Browsers, fetchLatestWaWebVersion, normalizeMessageContent, decryptPollVote, S_WHATSAPP_NET, getBinaryNodeChild, buildAckStanza } from 'baileys'
import pino from 'pino'

const { SUPABASE_URL, SUPABASE_ANON_KEY, SEGREDO_WHATSAPP, CHAVE_SESSAO } = process.env
const TEMPO_MAX = Number(process.env.TEMPO_MAX_MIN || 15) * 60_000
const inicio = Date.now()
const restante = () => TEMPO_MAX - (Date.now() - inicio)
const dormir = (ms) => new Promise((r) => setTimeout(r, ms))
// o log é público (repositório luminexus-robo): além de só registrar ids e contagens, a saída apaga qualquer sequência de
// 8+ dígitos (telefone) e jid (@s.whatsapp.net) que apareça numa mensagem de erro de biblioteca
const limpar = (t) => t.replace(/\d{8,}(@[\w.]+)?/g, '***').replace(/\S+@(s\.whatsapp\.net|lid|g\.us)/g, '***')
const log = (...a) => process.stdout.write(`${new Date().toISOString().slice(11, 19)} ${limpar(a.join(' '))}\n`)
// a criptografia do WhatsApp (libsignal) imprime sessões e chaves no console: o log do Actions fica guardado, então cala
for (const k of ['log', 'info', 'warn', 'debug', 'error', 'trace']) console[k] = () => {}
if (!SUPABASE_URL || !SUPABASE_ANON_KEY || !SEGREDO_WHATSAPP || !/^[0-9a-f]{64}$/i.test(CHAVE_SESSAO || '')) {
  log('Faltam variáveis: SUPABASE_URL, SUPABASE_ANON_KEY, SEGREDO_WHATSAPP, CHAVE_SESSAO (64 hex)'); process.exit(1)
}

async function rpc(fn, args) {
  const r = await fetch(`${SUPABASE_URL}/rest/v1/rpc/${fn}`, {
    method: 'POST',
    headers: { apikey: SUPABASE_ANON_KEY, Authorization: `Bearer ${SUPABASE_ANON_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ p_segredo: SEGREDO_WHATSAPP, ...args }),
  })
  // o log do Actions é público: do erro do banco vai só a mensagem curta (nunca "details"/"hint", que podem trazer dados)
  if (!r.ok) { const j = await r.json().catch(() => ({})); throw new Error(`${fn}: ${r.status} ${String(j?.message ?? '').slice(0, 160)}`) }
  const t = await r.text()
  return t ? JSON.parse(t) : null
}
// t = tarefa de whatsapp_robo_trabalho: canal_id identifica o número (igreja_id fica para o banco achar a igreja)
const alvo = (t) => ({ p_igreja: t.igreja_id, p_canal: t.canal_id })
const nome = (t) => `igreja ${t.igreja_id} canal ${t.canal_id}`
const estado = (t, p) => rpc('whatsapp_robo_estado', { ...alvo(t), p }).catch((e) => log('estado:', e.message))

// imagem da mensagem (0205): link assinado do Storage gerado pela tela. Só imagem de verdade (pelos primeiros bytes),
// até 5 MB; WebP/GIF/HEIC viram JPEG (o WhatsApp mostra WebP como figurinha). Falhou ou venceu: null = vai só o texto.
const IMAGEM_SITE = new URL(SUPABASE_URL).host
async function baixarImagem(url) {
  try {
    if (new URL(url).host !== IMAGEM_SITE) return null
    const r = await fetch(url, { signal: AbortSignal.timeout(30_000) })
    if (!r.ok) return null
    let b = Buffer.from(await r.arrayBuffer())
    if (b.length > 5 * 1024 * 1024) return null
    if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return { imagem: b, tipo: 'image/jpeg' }
    if (b[0] === 0x89 && b.toString('latin1', 1, 4) === 'PNG') return { imagem: b, tipo: 'image/png' }
    const { default: sharp } = await import('sharp')
    b = await sharp(b).rotate().jpeg({ quality: 85 }).toBuffer()
    return { imagem: b, tipo: 'image/jpeg' }
  } catch { return null }
}
const LEGENDA_MAX = 1000   // texto maior vai numa mensagem logo depois da imagem

// ------------------------------------------------------------------ sessão criptografada no banco
const CHAVE = Buffer.from(CHAVE_SESSAO, 'hex')
function cifrar(obj) {
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', CHAVE, iv)
  const dados = Buffer.concat([c.update(JSON.stringify(obj, BufferJSON.replacer), 'utf8'), c.final()])
  return Buffer.concat([iv, c.getAuthTag(), dados]).toString('base64')
}
function decifrar(txt) {
  const b = Buffer.from(txt, 'base64'), d = createDecipheriv('aes-256-gcm', CHAVE, b.subarray(0, 12))
  d.setAuthTag(b.subarray(12, 28))
  return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8'), BufferJSON.reviver)
}

/** estado de autenticação do Baileys em memória, carregado do banco e gravado aos poucos (só o que mudou) */
async function sessaoDoBanco(t) {
  // {chave: valor cifrado} em páginas de 1.000 chaves pela ordem da chave (0259): a sessão passou de 14 mil chaves e o JSON
  // único (0076) estourava o tempo do banco; sem a 0259 (erro), lê do jeito antigo
  let salvas = {}
  try {
    for (let depois = '', i = 0; i < 200; i++) {
      const r = await rpc('whatsapp_sessao_ler_parte', { ...alvo(t), p_depois: depois, p_limite: 1000 })
      Object.assign(salvas, r?.itens ?? {})
      if (!r?.ultima) break
      depois = r.ultima
    }
  } catch (e) {
    log(`sessão: leitura em partes falhou (${e?.message ?? e}); lendo de uma vez`)
    salvas = (await rpc('whatsapp_sessao_ler', alvo(t))) ?? {}
  }
  const mem = new Map()
  for (const [chave, valor] of Object.entries(salvas)) { try { mem.set(chave, decifrar(valor)) } catch { log('sessão: chave ilegível descartada') } }
  log(`${nome(t)}: sessão com ${mem.size} chave(s)`)
  const creds = mem.get('creds') ?? initAuthCreds()
  const sujas = new Map()   // chave -> valor cifrado | null (apagar)
  let gravando = Promise.resolve(), timer = null
  const marcar = (k, v) => { sujas.set(k, v == null ? null : cifrar(v)); if (!timer) timer = setTimeout(gravar, 1500) }
  function gravar() {
    timer = null
    if (!sujas.size) return gravando
    const itens = Object.fromEntries(sujas); sujas.clear()
    gravando = gravando.then(() => rpc('whatsapp_sessao_gravar', { ...alvo(t), p_itens: itens })).catch((e) => {
      log('sessão: falha ao gravar, tenta de novo', e.message)
      for (const [k, v] of Object.entries(itens)) if (!sujas.has(k)) sujas.set(k, v)
    })
    return gravando
  }
  return {
    novo: !mem.has('creds'),
    state: {
      creds,
      keys: {
        get: async (tipo, ids) => {
          const r = {}
          for (const id of ids) {
            let v = mem.get(`${tipo}-${id}`)
            if (tipo === 'app-state-sync-key' && v) v = proto.Message.AppStateSyncKeyData.fromObject(v)
            r[id] = v
          }
          return r
        },
        set: async (dados) => {
          for (const tipo in dados) for (const id in dados[tipo]) {
            const v = dados[tipo][id], k = `${tipo}-${id}`
            if (v) mem.set(k, v); else mem.delete(k)
            marcar(k, v)
          }
        },
      },
    },
    salvarCreds: () => marcar('creds', creds),
    descarregar: async () => { if (timer) clearTimeout(timer); await gravar(); await gravando; if (sujas.size) await gravar() },
  }
}

// ------------------------------------------------------------------ conexão
// versão do WhatsApp Web: a que vem no Baileys envelhece e o WhatsApp passa a recusar a conexão (405 desde 30/11/2026).
// Pergunta a atual a cada rodada; sem resposta, fica a do Baileys.
let VERSAO_WA = null
async function versaoWa() {
  try { const r = await fetchLatestWaWebVersion({ signal: AbortSignal.timeout(15_000) }); if (Array.isArray(r?.version)) VERSAO_WA = r.version } catch { /* fica a do Baileys */ }
  log(`WhatsApp Web ${VERSAO_WA ? VERSAO_WA.join('.') : 'versão do Baileys'}`)
}
const STATUS = { 3: 'ENTREGUE', 4: 'LIDO', 5: 'LIDO' }   // proto.WebMessageInfo.Status: DELIVERY_ACK, READ, PLAYED

/** conecta e devolve o socket aberto; refaz a conexão quando o WhatsApp pede (515 depois de parear) */
function conectar(t, sessao, { parear, numero, aoCodigo, ouvir }) {
  const enviadas = new Map()   // id -> mensagem (o celular pode pedir reenvio para decifrar)
  const capturados = new Map() // id da mensagem -> evento do plano de leitura
  return new Promise((resolve, reject) => {
    let codigoPedido = false, encerrado = false
    const abrir = () => {
      const sock = makeWASocket({
        auth: sessao.state,
        ...(VERSAO_WA ? { version: VERSAO_WA } : {}),
        logger: pino({ level: 'silent' }),
        browser: Browsers.ubuntu('Chrome'),
        markOnlineOnConnect: false,
        syncFullHistory: false,
        shouldSyncHistoryMessage: () => false,
        fireInitQueries: false,
        generateHighQualityLinkPreview: false,
        getMessage: async (key) => enviadas.get(key.id),
      })
      sock.enviadas = enviadas
      sock.capturados = capturados
      sock.ev.on('creds.update', sessao.salvarCreds)
      if (ouvir?.size) {
        sock.ev.on('messages.upsert', ({ messages, type }) => {
          for (const m of messages ?? []) {
            if (m?.key?.remoteJid?.endsWith('@g.us')) visto.qualquerGrupo++
            const ts = Number(m?.messageTimestamp)
            if (ts) { const min = Math.round((Date.now() / 1000 - ts) / 60); visto.idadeMin = Math.min(visto.idadeMin ?? min, min); visto.idadeMax = Math.max(visto.idadeMax ?? min, min) }
            visto.tipos[type] = (visto.tipos[type] ?? 0) + 1
            visto.ultima = Date.now()
            capturar(ouvir, capturados, m)
          }
        })
        // Só o grupo do plano é aberto. O WhatsApp manda a este aparelho cópia de TUDO que chega ao número (todos os grupos e
        // conversas); num número pessoal são milhares por dia, e decifrar tudo atrasava as reações/votos do plano em dias
        // (16/12/2026). O resto é confirmado ao servidor (ack, como o WhatsApp Web) e descartado sem decifrar nem guardar.
        // Recibos e avisos (receipt/notification) seguem normais. Do próprio número só as internas (category "peer": chaves,
        // sincronia); o que a pessoa manda pelo celular a outras conversas também vem para cá e é descartado.
        const doBaileys = sock.ws.listeners('CB:message')
        sock.ws.removeAllListeners('CB:message')
        sock.ws.on('CB:message', (node) => {
          const de = node?.attrs?.from ?? ''
          bruto.total++
          if (de.endsWith('@g.us')) bruto.grupos++
          if (ouvir.has(de)) {
            bruto.plano++
            const tp = node.attrs.type ?? '?'
            bruto.tipos[tp] = (bruto.tipos[tp] ?? 0) + 1
            if (node.attrs.offline != null) bruto.offline++
          } else if (!(eu.ids.includes(semAparelho(de)) && node.attrs.category === 'peer')) {
            bruto.descartadas++
            sock.sendNode(buildAckStanza(node, undefined, sock.authState.creds.me?.id)).catch(() => {})
            return
          }
          bruto.ultimaAberta = Date.now()
          for (const f of doBaileys) f(node)
        })
        // reação chega também por aqui (em algumas versões do Baileys só por aqui)
        sock.ev.on('messages.reaction', (lista) => {
          for (const { key, reaction } of lista ?? []) {
            if (!reaction?.key?.id) continue
            capturar(ouvir, capturados, { key: reaction.key, message: { reactionMessage: { key, text: reaction.text ?? '', senderTimestampMs: reaction.senderTimestampMs } },
              messageTimestamp: reaction.senderTimestampMs ? Math.floor(Number(reaction.senderTimestampMs) / 1000) : null }, 'evento')
          }
        })
      }
      sock.ev.on('messages.update', (lista) => {
        for (const { key, update } of lista) {
          const st = STATUS[update?.status]
          if (key?.fromMe && st) rpc('whatsapp_recibo', { ...alvo(t), p_mensagem_id: key.id, p_status: st }).catch(() => {})
        }
      })
      sock.ev.on('connection.update', async (u) => {
        if (u.qr && parear && !codigoPedido && !sessao.state.creds.registered) {
          codigoPedido = true
          try { aoCodigo(await sock.requestPairingCode(numero)) } catch (e) { reject(e) }
        }
        if (u.receivedPendingNotifications) sock.pendentesLidos = true
        if (u.connection === 'open') { encerrado = true; resolve(sock) }
        if (u.connection === 'close') {
          const cod = u.lastDisconnect?.error?.output?.statusCode
          if (cod === DisconnectReason.restartRequired) { log('reconectando (pedido do WhatsApp)'); abrir(); return }
          if (!encerrado) reject(Object.assign(new Error(`conexão fechada (${cod ?? '?'})`), { codigo: cod }))
          else sock.caiu = cod ?? true
        }
      })
    }
    abrir()
  })
}

// ------------------------------------------------------------------ tarefas
async function parear(t) {
  const sessao = await sessaoDoBanco(t)
  await estado(t, { rodando_seg: 300 })
  log(`${nome(t)}: pareando`)
  try {
    const sock = await Promise.race([
      conectar(t, sessao, {
        parear: true, numero: t.numero,
        aoCodigo: (codigo) => { log(`${nome(t)}: código gerado`); estado(t, { codigo, rodando_seg: 300 }) },
      }),
      dormir(Math.min(4 * 60_000, restante())).then(() => { throw new Error('o código não foi digitado a tempo') }),
    ])
    await dormir(8000)   // deixa o WhatsApp terminar de mandar as chaves iniciais
    await sessao.descarregar()
    const numero = (sock.user?.id ?? '').split(/[:@]/)[0] || t.numero
    await estado(t, { situacao: 'CONECTADO', numero, aviso: null, rodando_seg: 0 })
    log(`${nome(t)}: conectado`)
    sock.end(undefined)
  } catch (e) {
    await sessao.descarregar().catch(() => {})
    await estado(t, { situacao: 'DESCONECTADO', aviso: `Pareamento não concluído: ${e.message}. Peça um código novo.`, rodando_seg: 0 })
    log(`${nome(t)}: pareamento falhou: ${e.message}`)
  }
}

// ------------------------------------------------------------------ grupo de informativos (0243)
const semAparelho = (j) => (j ?? '').replace(/:\d+(?=@)/, '')
/** o número conectado é administrador do grupo? (participante pode vir como telefone ou como lid) */
function souAdmin(sock, g) {
  const eu = new Set([semAparelho(sock.user?.id), semAparelho(sock.user?.lid)].filter(Boolean))
  return (g.participants ?? []).some((p) => p.admin && [p.id, p.jid, p.lid, p.phoneNumber].some((x) => eu.has(semAparelho(x))))
}
/** quando a tela pede (ou uma vez por dia, enquanto algum grupo recebe): grava os grupos em que o número está.
 *  Devolve o mapa jid -> dados do grupo para conferir antes de mandar. Nada do grupo vai para o log. */
async function sincronizarGrupos(t, sock) {
  const mapa = new Map()
  try {
    if (!(await rpc('whatsapp_grupos_pedido', alvo(t)))) return mapa
    const todos = await sock.groupFetchAllParticipating()
    for (const g of Object.values(todos ?? {})) mapa.set(g.id, g)
    const lista = [...mapa.values()].map((g) => ({
      jid: g.id, nome: g.subject ?? '', so_admins: !!g.announce, sou_admin: souAdmin(sock, g), participantes: g.participants?.length ?? null,
    }))
    const n = await rpc('whatsapp_grupos_gravar', { ...alvo(t), p_grupos: lista })
    log(`${nome(t)}: ${n} grupo(s) gravado(s)`)
  } catch (e) { log(`${nome(t)}: grupos não lidos: ${e?.message ?? e}`) }
  return mapa
}

// ------------------------------------------------------------------ plano de leitura (0248)
const soNumero = (j) => (j?.endsWith('@s.whatsapp.net') ? semAparelho(j).split('@')[0] : null)
/** contagem do que chegou do grupo do plano, para o log (só números) */
const visto = { total: 0, grupo: 0, semConteudo: 0, cifrada: 0, reacao: 0, reacaoEvento: 0, texto: 0, outro: 0, deMim: 0, qualquerGrupo: 0, tipos: {},
  voto: 0, votoSemEnquete: 0, votoNaoDecifrado: 0 }
/** enquetes "Leu?" do plano (0253): id da mensagem -> { segredo (messageSecret), li (sha256 da opção que marca como lido) } */
const enquetes = new Map()
/** jids do próprio número (telefone e lid), para decifrar o voto: o WhatsApp usa o do criador da enquete */
const eu = { ids: [] }
const sha256 = (t) => createHash('sha256').update(t).digest('hex')
/** o mesmo, mas do que veio do servidor antes de decifrar (nó "message"); tipos = text/reaction/media… */
const bruto = { total: 0, grupos: 0, plano: 0, offline: 0, descartadas: 0, tipos: {} }
/** guarda a reação ou a mensagem curta de um grupo do plano (nada vai para o log) */
function capturar(ouvir, capturados, m, origem) {
  const k = m?.key
  visto.total++
  if (!k?.id || !ouvir.has(k.remoteJid)) return
  visto.grupo++
  if (k.fromMe) visto.deMim++
  const c = normalizeMessageContent(m.message)
  if (!c) { visto.semConteudo++; if (m.messageStubType === proto.WebMessageInfo.StubType.CIPHERTEXT) visto.cifrada++; return }
  // do próprio número só conta voto ou reação feitos no celular (o robô não vota nem reage): é a pessoa dona do número
  // (na TIBB o número da igreja é o pessoal do Marcus, 16/12/2026). Texto do próprio número é a própria mensagem do plano.
  if (k.fromMe && !(c.pollUpdateMessage || c.reactionMessage)) return
  if (c.reactionMessage) visto[origem === 'evento' ? 'reacaoEvento' : 'reacao']++
  else if (c.pollUpdateMessage) visto.voto++
  else if (c.conversation ?? c.extendedTextMessage?.text) visto.texto++
  else visto.outro++
  const jids = [k.participant, k.participantAlt].filter(Boolean).map(semAparelho)
  if (k.fromMe) for (const j of eu.ids) if (!jids.includes(j)) jids.push(j)
  const base = {
    grupo: k.remoteJid, autor: jids.find((j) => j.endsWith('@lid')) ?? jids[0] ?? null,
    telefone: soNumero(jids.find((j) => j.endsWith('@s.whatsapp.net'))), nome: (m.pushName ?? '').slice(0, 80) || null,
    em: Number(m.messageTimestamp) || null,
  }
  if (!base.autor) return
  if (c.pollUpdateMessage) {   // voto na enquete "Leu?" (0253): "✅ Li" marca; a outra opção ou tirar o voto desmarca
    const pu = c.pollUpdateMessage
    const id = pu.pollCreationMessageKey?.id
    const e = enquetes.get(id)
    if (!e || !pu.vote) { visto.votoSemEnquete++; return }
    let voto = null
    for (const criador of eu.ids) {
      for (const votante of jids) {
        try { voto = decryptPollVote(pu.vote, { pollEncKey: e.segredo, pollCreatorJid: criador, pollMsgId: id, voterJid: votante }); break } catch { /* outro jid */ }
      }
      if (voto) break
    }
    if (!voto) { visto.votoNaoDecifrado++; return }
    const li = (voto.selectedOptions ?? []).some((o) => Buffer.from(o).toString('hex') === e.li)
    capturados.set(`${id}:${base.autor}`, { ...base, tipo: 'REACAO', alvo: id, emoji: li ? '✅' : '',
      em: pu.senderTimestampMs ? Math.floor(Number(pu.senderTimestampMs) / 1000) : base.em })
    return
  }
  if (c.reactionMessage) {
    const r = c.reactionMessage
    capturados.set(origem === 'evento' ? `${r.key?.id}:${base.autor}` : k.id, { ...base, tipo: 'REACAO', alvo: r.key?.id ?? null, emoji: r.text ?? '',
      em: r.senderTimestampMs ? Math.floor(Number(r.senderTimestampMs) / 1000) : base.em })
    return
  }
  const texto = c.conversation ?? c.extendedTextMessage?.text
  if (!texto) return
  capturados.set(k.id, { ...base, tipo: 'TEXTO', texto: texto.slice(0, 80), alvo: c.extendedTextMessage?.contextInfo?.stanzaId ?? null })
}
/** completa o telefone de quem veio só com o id do WhatsApp (lid) e manda tudo ao banco; fim = registra a captura */
async function gravarCapturas(t, sock) {
  const eventos = [...sock.capturados.values()].sort((a, b) => (a.em ?? 0) - (b.em ?? 0))
  sock.capturados.clear()
  const semFone = eventos.filter((e) => !e.telefone && e.autor?.endsWith('@lid'))
  if (semFone.length) {
    const mapa = new Map()
    for (const g of new Set(semFone.map((e) => e.grupo))) {
      const meta = await sock.groupMetadata(g).catch(() => null)
      for (const p of meta?.participants ?? []) {
        const lid = [p.id, p.lid].map(semAparelho).find((j) => j?.endsWith('@lid'))
        const pn = [p.phoneNumber, p.jid, p.id].map(semAparelho).find((j) => j?.endsWith('@s.whatsapp.net'))
        if (lid && pn) mapa.set(lid, soNumero(pn))
      }
    }
    for (const e of semFone) {
      e.telefone = mapa.get(e.autor) ?? soNumero(semAparelho(await Promise.resolve(sock.signalRepository?.lidMapping?.getPNForLID?.(e.autor)).catch(() => null)))
    }
  }
  let marcadas = 0, desmarcadas = 0, ignoradas = 0
  for (let i = 0; i === 0 || i < eventos.length; i += 500) {
    const lote = eventos.slice(i, i + 500)
    const r = await rpc('plano_leitura_capturar', { ...alvo(t), p_eventos: lote, p_fim: i + 500 >= eventos.length })
    marcadas += r?.marcadas ?? 0; desmarcadas += r?.desmarcadas ?? 0; ignoradas += r?.ignoradas ?? 0
  }
  log(`${nome(t)}: plano de leitura: ${eventos.length} evento(s), ${marcadas} marcada(s), ${desmarcadas} desmarcada(s), ${ignoradas} ignorada(s)`)
  log(`${nome(t)}: chegou ao robô: ${visto.total} mensagem(ns), ${visto.grupo} do grupo do plano (${visto.reacao} reação, ${visto.reacaoEvento} reação por evento, ` +
      `${visto.texto} texto, ${visto.outro} outra, ${visto.deMim} do próprio número, ${visto.semConteudo} sem conteúdo, ${visto.cifrada} não decifrada); ` +
      `${visto.qualquerGrupo} de qualquer grupo; tipos ${JSON.stringify(visto.tipos)}; votos ${visto.voto} (${visto.votoSemEnquete} de enquete desconhecida, ` +
      `${visto.votoNaoDecifrado} não decifrado(s); ${enquetes.size} enquete(s) conhecida(s))`)
  log(`${nome(t)}: idade do que chegou: ${visto.idadeMin ?? '-'} a ${visto.idadeMax ?? '-'} min; fim da fila guardada: ${sock.pendentesLidos ? 'sim' : 'não'}`)
  log(`${nome(t)}: do servidor (antes de decifrar): ${bruto.total} mensagem(ns), ${bruto.descartadas} descartada(s) sem abrir, ${bruto.grupos} de grupos, ${bruto.plano} do grupo do plano ` +
      `(${bruto.offline} guardadas enquanto desligado; tipos ${JSON.stringify(bruto.tipos)})`)
}

/** quem está no grupo do plano conta como leitor (0258): manda os membros (lid e telefone), sem o próprio número; o banco
 *  cria os leitores novos, marca quem saiu e tira o retrato do total do dia. Log só com contagens. */
async function membrosDoPlano(t, sock, ouvir) {
  for (const jid of ouvir) {
    try {
      const meta = await sock.groupMetadata(jid)
      const membros = []
      for (const p of meta?.participants ?? []) {
        const ids = [p.id, p.jid, p.lid, p.phoneNumber].map(semAparelho).filter(Boolean)
        if (ids.some((x) => eu.ids.includes(x))) continue
        const lid = ids.find((j) => j.endsWith('@lid')) ?? null
        let pn = ids.find((j) => j.endsWith('@s.whatsapp.net')) ?? null
        if (!pn && lid) pn = semAparelho(await Promise.resolve(sock.signalRepository?.lidMapping?.getPNForLID?.(lid)).catch(() => null)) || null
        if (pn && eu.ids.includes(pn)) continue
        membros.push({ lid, telefone: soNumero(pn) })
      }
      const r = await rpc('plano_leitura_membros_grupo', { ...alvo(t), p_membros: membros })
      log(`${nome(t)}: plano de leitura: ${membros.length} membro(s) no grupo; ${r?.novos ?? 0} leitor(es) novo(s), ${r?.sairam ?? 0} saíram`)
    } catch (e) { log(`${nome(t)}: membros do grupo do plano não lidos: ${e?.message ?? e}`) }
  }
}

async function enviar(t) {
  const sessao = await sessaoDoBanco(t)
  if (sessao.novo) { await estado(t, { situacao: 'DESCONECTADO', aviso: 'Sessão não encontrada: conecte o número de novo.', rodando_seg: 0 }); return }
  await estado(t, { rodando_seg: 120 })
  const ouvir = new Set((await rpc('plano_leitura_capturar', { ...alvo(t), p_eventos: [], p_fim: false }).catch(() => null))?.grupos ?? [])
  if (ouvir.size) {
    for (const e of (await rpc('plano_leitura_enquetes', alvo(t)).catch(() => null)) ?? []) {
      if (e?.id && e?.segredo && e?.li) enquetes.set(e.id, { segredo: Buffer.from(e.segredo, 'base64'), li: sha256(e.li) })
    }
  }
  eu.ids = [sessao.state.creds.me?.id, sessao.state.creds.me?.lid].filter(Boolean).map(semAparelho)
  let sock
  try {
    sock = await Promise.race([conectar(t, sessao, { ouvir }), dormir(90_000).then(() => { throw new Error('tempo esgotado ao conectar') })])
  } catch (e) {
    await sessao.descarregar().catch(() => {})
    if (e.codigo === DisconnectReason.loggedOut) {
      await estado(t, { situacao: 'DESCONECTADO', aviso: 'O celular desconectou este aparelho (WhatsApp › Dispositivos conectados). Conecte de novo.', rodando_seg: 0 })
    } else {
      await estado(t, { aviso: `Não conectou: ${e.message}`, rodando_seg: 0 })
    }
    log(`${nome(t)}: não conectou: ${e.message}`)
    return
  }
  log(`${nome(t)}: conectado, lote de até ${t.lote}`)
  try {   // sem pre-keys no servidor, quem manda pela primeira vez não consegue cifrar para este aparelho: repõe quando baixas
    const r = await sock.query({ tag: 'iq', attrs: { id: sock.generateMessageTag(), xmlns: 'encrypt', type: 'get', to: S_WHATSAPP_NET }, content: [{ tag: 'count', attrs: {} }] })
    const n = Number(getBinaryNodeChild(r, 'count')?.attrs?.value)
    if (Number.isFinite(n) && n < 50) { await sock.uploadPreKeys(200); log(`${nome(t)}: pre-keys no servidor: ${n}, repostas 200`) }
  } catch (e) { log(`${nome(t)}: pre-keys não conferidas (${e.message})`) }
  await estado(t, { conectou: true })   // apaga o aviso "Não conectou: …" de rodadas anteriores (0239)
  await dormir(5000)   // recibos atrasados e notificações chegam logo ao conectar
  if (ouvir.size) {    // plano de leitura: espera chegarem as mensagens que ficaram no WhatsApp enquanto o robô estava desligado
    // O Baileys pede só o primeiro lote (100) dessa fila; o WhatsApp Web pede o próximo até o servidor dizer que acabou. Sem isso,
    // num número que está em muitos grupos a fila cresce mais que os lotes e as reações/votos de hoje nunca chegam (16/12/2026).
    const ate = Date.now() + 180_000
    let lotes = 0
    while (!sock.pendentesLidos && !sock.caiu && Date.now() < ate && restante() > 5 * 60_000) {
      await dormir(2000)
      if (sock.pendentesLidos) break
      await sock.sendNode({ tag: 'ib', attrs: {}, content: [{ tag: 'offline_batch', attrs: { count: '100' } }] }).catch(() => {})
      lotes++
    }
    // as abertas são decifradas uma a uma depois de chegar: espera acabar (5 s sem nada novo, no máximo 60 s)
    for (let i = 0; i < 60 && Date.now() - Math.max(bruto.ultimaAberta ?? 0, visto.ultima ?? 0) < 5000; i++) await dormir(1000)
    log(`${nome(t)}: fila guardada: ${lotes} lote(s) a mais pedido(s); chegou ao fim: ${sock.pendentesLidos ? 'sim' : 'não'}`)
    await membrosDoPlano(t, sock, ouvir)
  }
  const grupos = await sincronizarGrupos(t, sock)
  let n = 0
  while (n < t.lote && restante() > 3 * 60_000 && !sock.caiu) {
    await estado(t, { rodando_seg: 180 })
    const [m] = (await rpc('whatsapp_proximo', alvo(t))) ?? []
    if (!m) break
    try {
      let conta
      if (m.telefone.endsWith('@g.us')) {
        // grupo de informativos (0243): confere se o número ainda está no grupo e se pode mandar
        const g = grupos.get(m.telefone) ?? await sock.groupMetadata(m.telefone).catch(() => null)
        const problema = !g ? 'o número da igreja não está no grupo (inclua o número e busque os grupos de novo)'
          : g.announce && !souAdmin(sock, g) ? 'no grupo só administradores mandam: torne o número da igreja administrador' : null
        if (problema) { await rpc('whatsapp_marcar', { p_id: m.id, p_resultado: 'FALHA', p_erro: problema }); log(`#${m.id} grupo indisponível`); continue }
        conta = { jid: m.telefone }
      } else {
        ;[conta] = (await sock.onWhatsApp(m.telefone)) ?? []
        if (!conta?.exists) { await rpc('whatsapp_marcar', { p_id: m.id, p_resultado: 'SEM_WHATSAPP' }); log(`#${m.id} sem WhatsApp`); continue }
      }
      // "digitando…" por alguns segundos, como uma pessoa
      await sock.presenceSubscribe(conta.jid).catch(() => {})
      await sock.sendPresenceUpdate('composing', conta.jid).catch(() => {})
      await dormir(randomInt(2500, 6000))
      await sock.sendPresenceUpdate('paused', conta.jid).catch(() => {})
      const img = m.imagem_url ? await baixarImagem(m.imagem_url) : null
      if (m.imagem_url && !img) log(`#${m.id} imagem não baixou: vai só o texto`)
      let r
      if (m.enquete?.nome && m.enquete?.opcoes?.length >= 2) {
        // enquete "Leu?" do plano de leitura (0253): guarda o segredo para decifrar os votos nas próximas rodadas
        r = await sock.sendMessage(conta.jid, { poll: { name: m.enquete.nome, values: m.enquete.opcoes, selectableCount: 1 } })
        const segredo = r?.message?.messageContextInfo?.messageSecret
        if (r?.key?.id && segredo) {
          enquetes.set(r.key.id, { segredo: Buffer.from(segredo), li: sha256(m.enquete.opcoes[0]) })
          await rpc('whatsapp_enquete_gravar', { ...alvo(t), p_id: m.id, p_chave: Buffer.from(segredo).toString('base64') })
            .catch((e) => log(`#${m.id} segredo da enquete não gravado: ${e.message}`))
        }
      } else if (img && m.texto.length <= LEGENDA_MAX) {
        r = await sock.sendMessage(conta.jid, { image: img.imagem, mimetype: img.tipo, caption: m.texto })
      } else {
        if (img) {
          const ri = await sock.sendMessage(conta.jid, { image: img.imagem, mimetype: img.tipo })
          if (ri?.key?.id) sock.enviadas.set(ri.key.id, ri.message)
          await dormir(randomInt(1500, 3500))
        }
        r = await sock.sendMessage(conta.jid, { text: m.texto })
      }
      if (r?.key?.id) sock.enviadas.set(r.key.id, r.message)
      await rpc('whatsapp_marcar', { p_id: m.id, p_resultado: 'OK', p_mensagem_id: r?.key?.id ?? null })
      n++
      log(`#${m.id} enviada (${n})`)
    } catch (e) {
      await rpc('whatsapp_marcar', { p_id: m.id, p_resultado: 'FALHA', p_erro: String(e?.message ?? e).slice(0, 300) }).catch(() => {})
      log(`#${m.id} falhou: ${e?.message ?? e}`)
      if (sock.caiu) break
    }
    if (n < t.lote) await dormir(randomInt(t.intervalo_min * 1000, t.intervalo_max * 1000 + 1))
  }
  await dormir(15_000)   // tempo para as confirmações de entrega das últimas
  if (ouvir.size) await gravarCapturas(t, sock).catch((e) => log(`${nome(t)}: plano de leitura não gravado: ${e?.message ?? e}`))
  await sessao.descarregar()
  await estado(t, { rodando_seg: 0, ...(sock.caiu === DisconnectReason.loggedOut ? { situacao: 'DESCONECTADO', aviso: 'O celular desconectou este aparelho. Conecte de novo.' } : {}) })
  log(`${nome(t)}: ${n} enviada(s) neste lote`)
  try { sock.end(undefined) } catch { /* já fechado */ }
}

// ------------------------------------------------------------------ principal
try {
  const tarefas = (await rpc('whatsapp_robo_trabalho', { p_versao: 2 })) ?? []
  if (tarefas.length) await versaoWa()   // 2 = também os números dos ministérios (0238)
  log(`${tarefas.length} número(s) com trabalho`)
  // números em paralelo: cada um com sua conexão e seus limites (um não espera o outro)
  await Promise.all(tarefas.map(async (t) => {
    try { await (t.modo === 'PAREAR' ? parear(t) : enviar(t)) }
    catch (e) { log(`${nome(t)}: erro: ${e.message}`); await estado(t, { rodando_seg: 0 }) }
  }))
} catch (e) {
  log('erro:', e.message); process.exitCode = 1
}
setTimeout(() => process.exit(), 2000)   // o socket do Baileys deixa temporizadores vivos
