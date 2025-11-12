use chrono::{DateTime, Utc}; // para timestamps (datas/horários)
use rand::Rng; // para gerar nonces/valores aleatórios
use serde::{Deserialize, Serialize}; // (de)serialização para facilitar hashing/debug
use sha2::{Digest, Sha256}; // SHA-256 para cálculo de hashes
use std::sync::mpsc::{self, Receiver, Sender}; // canais para comunicação entre threads
use std::sync::{Arc, Mutex}; // Arc + Mutex para compartilhar ledgers entre threads com segurança
use std::thread; // spawn de threads
use std::time::Duration; // sleeps e timeouts

// -----------------------------
// Definição de estruturas básicas
// -----------------------------

// Uma transação minimalista usada na simulação.
// Cada campo é intencionalmente simples para focar nos conceitos básicos.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct Transaction {
    from: String,
    to: String,
    amount: u64,
    signature: String, // assinatura simplificada (somente uma string neste exemplo)
}

// Estrutura de bloco usada pela cadeia local.
// Contém campos essenciais: índice, hash anterior, timestamp, transações, nonce e hash do bloco.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct Block {
    index: u64,
    previous_hash: String,
    timestamp: DateTime<Utc>,
    transactions: Vec<Transaction>,
    nonce: u64,
    hash: String,
    poh_hash: String, // campo para simular Proof-of-History (simplificado)
    proposer: String, // id do nó que propôs o bloco
}

// Implementações auxiliares do bloco, incluindo construtor e cálculo de hash.
impl Block {
    // Construtor simples: gera timestamp e nonce, calcula o hash final.
    fn new(
        index: u64,
        previous_hash: String,
        transactions: Vec<Transaction>,
        proposer: String,
        poh_hash: String,
    ) -> Self {
        let timestamp = Utc::now(); // pega o tempo atual
        let nonce = rand::thread_rng().r#gen(); 


        // cria uma instância do bloco com hash temporariamente vazio
        let mut block = Block {
            index,
            previous_hash,
            timestamp,
            transactions,
            nonce,
            hash: String::new(),
            poh_hash,
            proposer,
        };

        // calcula o hash definitivo do bloco (inclui vários campos relevantes)
        block.hash = block.calculate_hash();
        block
    }

    // Serializa campos relevantes e computa SHA-256 retornando uma string hexadecimal.
    fn calculate_hash(&self) -> String {
        // serializamos uma tupla com os campos que queremos incluir no hash
        let serialized = serde_json::to_string(&(
            self.index,
            &self.previous_hash,
            &self.timestamp,
            &self.transactions,
            self.nonce,
            &self.poh_hash,
            &self.proposer,
        ))
        .expect("failed to serialize block for hashing");

        // usa SHA-256 sobre os bytes serializados
        let mut hasher = Sha256::new();
        hasher.update(serialized.as_bytes());
        format!("{:x}", hasher.finalize())
    }
}

// -----------------------------
// Ledger local: Blockchain simplificada
// -----------------------------

// Estrutura que representa a cadeia local de cada nó (ledger em memória).
struct Blockchain {
    chain: Vec<Block>,
}

impl Blockchain {
    // Cria uma nova chain com um bloco genesis inicializado com valores fixos.
    fn new() -> Self {
        let genesis = Block {
            index: 0,
            previous_hash: String::from("0"),
            timestamp: Utc::now(),
            transactions: vec![],
            nonce: 0,
            hash: String::from("genesis_hash"),
            poh_hash: String::from("poh_genesis"),
            proposer: String::from("genesis"),
        };
        Blockchain { chain: vec![genesis] }
    }

    // Retorna o hash do último bloco (útil para validar novos blocos)
    fn last_hash(&self) -> String {
        self.chain.last().unwrap().hash.clone()
    }

    // Tenta adicionar um bloco ao ledger com validações básicas.
    // Verifica se o previous_hash bate e se o hash do bloco é consistente.
    fn add_block(&mut self, block: Block) -> Result<(), String> {
        if block.previous_hash != self.last_hash() {
            return Err("previous_hash mismatch".into());
        }
        if block.calculate_hash() != block.hash {
            return Err("block hash is invalid".into());
        }
        // (aqui você poderia validar assinaturas das transações, saldos, etc.)
        self.chain.push(block);
        Ok(())
    }
}

// -----------------------------
// Mensagens entre nós (simulação)
// -----------------------------

// Tipo de mensagem transmitida via canais entre threads.
// Pode ser uma nova transação ou um bloco proposto.
#[derive(Debug, Clone)]
enum Message {
    NewTransaction(Transaction),
    ProposedBlock(Block),
}

// -----------------------------
// Função que simula o comportamento de um validador/nó
// -----------------------------

// Cada nó roda essa função em sua própria thread.
// Recebe um Receiver para receber mensagens e um vetor de Senders para broadcast.
fn validator_node(
    id: String,
    rx: Receiver<Message>,
    txs_out: Vec<Sender<Message>>, // canais para enviar mensagens a todos os peers (broadcast)
    ledger: Arc<Mutex<Blockchain>>, // ledger local protegido por Mutex
    stake: u64,                     // stake simulado (apenas informativo aqui)
    total_validators: usize,        // número total de validadores na simulação
    position: usize,                // posição do nó na rotação de líderes
) {
    // mempool local do nó: armazena transações recebidas
    let mut mempool: Vec<Transaction> = Vec::new();

    // estado local de "PoH" simplificado (somente uma string encadeada)
    let mut local_poh = format!("poh_{}", id);

    // loop principal: processa mensagens e, quando for líder do round, propõe blocos
    loop {
        // tenta ler mensagens com timeout curto para poder executar lógica periódica
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(msg) => match msg {
                Message::NewTransaction(tx) => {
                    // adiciona transação ao mempool local
                    println!("[{}] recebeu tx: {:?}", id, tx);
                    mempool.push(tx);
                }
                Message::ProposedBlock(block) => {
                    // ao receber um bloco proposto, tenta adicioná-lo ao ledger local
                    println!("[{}] recebeu bloco proposto idx={} por {}", id, block.index, block.proposer);
                    let mut chain = ledger.lock().unwrap();
                    if let Err(e) = chain.add_block(block.clone()) {
                        // se falhar na validação, loga o erro
                        println!("[{}] falha ao adicionar bloco: {}", id, e);
                    } else {
                        // se sucesso, atualiza o poh local e limpa mempool das txs inclusas
                        println!("[{}] bloco idx={} adicionado", id, block.index);
                        local_poh = block.poh_hash.clone();
                        for tx in block.transactions {
                            // remove da mempool as transações que já foram incluídas
                            mempool.retain(|m| m.signature != tx.signature);
                        }
                    }
                }
            },
            Err(_) => {
                // timeout ocorreu — segue para a lógica de proposição (se for líder)
            }
        }

        // lógica simples de eleição de líder: líder = height % total_validators == position
        let current_height = { ledger.lock().unwrap().chain.len() as usize };

        // se for o líder do round atual e tiver transações, propõe um bloco
        if current_height % total_validators == position && !mempool.is_empty() {
            // pega até 4 transações do mempool (simula batch)
            let batch: Vec<Transaction> = mempool.drain(0..std::cmp::min(4, mempool.len())).collect();

            // calcula novo PoH local como hash(local_poh || timestamp || id)
            let poh_input = format!("{}:{}:{}", local_poh, Utc::now(), id);
            let mut hasher = Sha256::new();
            hasher.update(poh_input.as_bytes());
            let new_poh = format!("{:x}", hasher.finalize());

            // pega o hash do bloco anterior do ledger local
            let previous = { ledger.lock().unwrap().last_hash() };

            // constrói o bloco e calcula seu hash no construtor
            let block = Block::new(current_height as u64, previous, batch, id.clone(), new_poh.clone());

            // log simples para visualização
            println!("[{}] propondo bloco idx={} hash={}", id, block.index, &block.hash[..8]);

            // broadcast: envia o bloco para todos os peers (incluindo a si mesmo)
            for peer in &txs_out {
                let _ = peer.send(Message::ProposedBlock(block.clone()));
            }

            // atualiza o poh local com o novo valor
            local_poh = new_poh;

            // espera curto período para simular tempo entre rounds
            thread::sleep(Duration::from_millis(300));
        }

        // pequeno sleep para evitar busy-wait e reduzir uso de CPU
        thread::sleep(Duration::from_millis(10));
    }
}

// -----------------------------
// Função principal: monta a simulação e inicializa threads
// -----------------------------

fn main() {
    // quantos validadores queremos simular localmente
    let validator_count = 4;

    // vetores para armazenar handles (não faremos join neste demo) apenas para referência
    let mut handles = vec![];

    // criamos canais ponto-a-ponto: um Receiver por validador e um vetor de Senders para broadcast
    let mut senders: Vec<Sender<Message>> = Vec::new();
    let mut receivers: Vec<Receiver<Message>> = Vec::new();

    for _ in 0..validator_count {
        let (s, r) = mpsc::channel::<Message>();
        senders.push(s);
        receivers.push(r);
    }

    // cada validador terá seu ledger local (simulação de replicação: cada nó começa com genesis)
    let ledgers: Vec<Arc<Mutex<Blockchain>>> = (0..validator_count)
        .map(|_| Arc::new(Mutex::new(Blockchain::new())))
        .collect();

    // spawn dos validadores: cada um pega um Receiver e clona os Senders para broadcast
    for i in 0..validator_count {
        let id = format!("validator-{}", i);

        // move o primeiro receiver disponível para esta thread
        let rx = receivers.remove(0);

        // clone dos senders para que o nó possa enviar mensagens a todos (broadcast)
        let mut outs = vec![];
        for s in &senders {
            outs.push(s.clone());
        }

        // cada nó usa seu próprio Arc<Mutex<Blockchain>> (ledger local)
        let ledger = ledgers[i].clone();

        // stake apenas ilustrativo (não afeta a lógica de seleção neste demo)
        let stake = 1000u64 + (i as u64) * 100;
        let total = validator_count;
        let pos = i; // posição na rotação

        // cria a thread do nó
        let handle = thread::spawn(move || {
            validator_node(id, rx, outs, ledger, stake, total, pos);
        });

        handles.push(handle);
    }

    // thread que gera transações e as broadcasta para todos os validadores
    let txs_senders = senders.clone();
    thread::spawn(move || {
        let mut nonce = 0u64;
        loop {
            // cria uma transação simples com signature identificadora
            let tx = Transaction {
                from: "alice".into(),
                to: "bob".into(),
                amount: (nonce % 10) + 1,
                signature: format!("sig_{}", nonce),
            };

            // envia a mesma transação para todos os validadores
            for s in &txs_senders {
                let _ = s.send(Message::NewTransaction(tx.clone()));
            }

            nonce += 1;

            // intervalo entre transações (aumente/diminuia para testar throughput)
            thread::sleep(Duration::from_millis(120));

            // condição de parada da geração para o demo
            if nonce > 80 {
                break;
            }
        }
    });

    // deixa a simulação rodar por X segundos para acumular blocos
    thread::sleep(Duration::from_secs(10));

    // imprime o estado final de cada ledger (visualização do que foi replicado)
    for (i, ledger) in ledgers.iter().enumerate() {
        let chain = ledger.lock().unwrap();
        println!("=== Ledger do validator-{} (height {}) ===", i, chain.chain.len());
        for b in &chain.chain {
            println!("idx={} proposer={} txs={} hash={}", b.index, b.proposer, b.transactions.len(), &b.hash[..8]);
        }
    }

    // nota: para fins didáticos, não fazemos um shutdown elegante das threads.
    println!("Demo finalizado.");
}
