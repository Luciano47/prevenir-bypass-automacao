<?php
// autenticacao_segura.php - Prevenir bypass de autenticação
//
// Cadastro e login seguros em PHP:
//   - senha guardada só como hash (password_hash), nunca em texto simples
//   - verificação com password_verify (comparação segura)
//   - consulta com placeholders (sem SQL Injection no login)
//   - hash fictício quando o usuário não existe (não vaza quem está
//     cadastrado pelo tempo de resposta — ataque de temporização)
//   - bloqueio após tentativas seguidas (freio contra força bruta /
//     automação tentando senhas em massa)
//
// Uso na linha de comando:
//   php autenticacao_segura.php    roda a demonstração completa
//
// Requer a extensão pdo_sqlite (banco de demonstração em memória).

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "Este programa deve ser executado na linha de comando.\n");
    exit(2);
}

if (!extension_loaded('pdo_sqlite')) {
    fwrite(STDERR, "Erro: extensão pdo_sqlite não está instalada.\n");
    exit(2);
}

const MAX_TENTATIVAS = 5;      // falhas seguidas antes do bloqueio
const BLOQUEIO_SEGUNDOS = 300; // 5 minutos de bloqueio

$pdo = new PDO('sqlite::memory:', null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
]);
$pdo->exec(
    'CREATE TABLE users (
        id INTEGER PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        senha_hash TEXT NOT NULL,
        tentativas INTEGER NOT NULL DEFAULT 0,
        bloqueado_ate INTEGER NOT NULL DEFAULT 0
    )'
);

/** Ao registrar: guarda só o hash, nunca a senha. */
function registrar(PDO $pdo, string $email, string $senha): bool
{
    $hash = password_hash($senha, PASSWORD_DEFAULT);
    $stmt = $pdo->prepare(
        'INSERT OR IGNORE INTO users (email, senha_hash) VALUES (?, ?)'
    );
    $stmt->execute([$email, $hash]);
    return $stmt->rowCount() > 0;
}

/**
 * Ao fazer login: placeholders + password_verify + freio de tentativas.
 * Retorna true só com e-mail e senha corretos e conta não bloqueada.
 */
function login(PDO $pdo, string $email, string $senha): bool
{
    $stmt = $pdo->prepare(
        'SELECT id, senha_hash, tentativas, bloqueado_ate FROM users WHERE email = ?'
    );
    $stmt->execute([$email]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if ($user === false) {
        // Usuário não existe: verifica contra um hash fictício para o
        // tempo de resposta ser igual ao de senha errada. Assim, ninguém
        // descobre quais e-mails estão cadastrados medindo o relógio.
        password_verify($senha, password_hash('ficticia', PASSWORD_DEFAULT));
        return false;
    }

    if ((int) $user['bloqueado_ate'] > time()) {
        return false; // conta em bloqueio por excesso de tentativas
    }

    if (password_verify($senha, $user['senha_hash'])) {
        // Login bem-sucedido: zera o contador de falhas.
        // (Num site de verdade, aqui também vai session_regenerate_id(true).)
        $pdo->prepare('UPDATE users SET tentativas = 0, bloqueado_ate = 0 WHERE id = ?')
            ->execute([$user['id']]);
        return true;
    }

    // Senha errada: conta a falha e bloqueia ao atingir o limite.
    $tentativas = (int) $user['tentativas'] + 1;
    $bloqueadoAte = $tentativas >= MAX_TENTATIVAS ? time() + BLOQUEIO_SEGUNDOS : 0;
    $pdo->prepare('UPDATE users SET tentativas = ?, bloqueado_ate = ? WHERE id = ?')
        ->execute([$tentativas, $bloqueadoAte, $user['id']]);
    return false;
}

function resultado(string $rotulo, bool $ok): void
{
    echo '  ' . $rotulo . ': ' . ($ok ? "✅ entrou\n" : "🚫 negado\n");
}

echo "=== Prevenir bypass de autenticação ===\n\n";

echo "Cadastro de luciano@exemplo.com\n";
echo registrar($pdo, 'luciano@exemplo.com', 'MinhaSenhaForte123')
    ? "  ✅ cadastrado (senha guardada só como hash)\n"
    : "  🚫 e-mail já cadastrado\n";

echo "\nTentativas de login:\n";
resultado('Senha correta', login($pdo, 'luciano@exemplo.com', 'MinhaSenhaForte123'));
resultado('Senha errada', login($pdo, 'luciano@exemplo.com', 'senha123'));
resultado("Bypass clássico ' OR '1'='1 no e-mail", login($pdo, "' OR '1'='1", 'qualquer'));
resultado("Bypass clássico ' OR '1'='1 na senha", login($pdo, 'luciano@exemplo.com', "' OR '1'='1"));
resultado('Usuário que não existe', login($pdo, 'ninguem@exemplo.com', 'qualquer'));

echo "\nAutomação tentando senhas em massa (força bruta):\n";
for ($i = 1; $i <= MAX_TENTATIVAS; $i++) {
    resultado("Tentativa errada {$i}", login($pdo, 'luciano@exemplo.com', "chute{$i}"));
}
resultado('Senha correta durante o bloqueio', login($pdo, 'luciano@exemplo.com', 'MinhaSenhaForte123'));

echo "\nResumo: hash + placeholders + limite de tentativas = sem bypass.\n";
