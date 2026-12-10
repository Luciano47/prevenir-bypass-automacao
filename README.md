# Prevenir bypass de autenticação

Cadastro e login seguros em PHP — sem atalho para invasor
nem para automação tentando senhas em massa.

## As defesas

```php
// Ao registrar: guarda só o hash, nunca a senha
$hash = password_hash($_POST['password'], PASSWORD_DEFAULT);

// Ao fazer login: comparação segura contra o hash do banco
if (password_verify($_POST['password'], $hashFromDb)) {
    // Login bem-sucedido
}
```

1. **Senha só como hash** — `password_hash()` no cadastro,
   `password_verify()` no login. Se o banco vazar, as senhas
   não vazam junto.
2. **Consulta com placeholders** — o bypass clássico
   `' OR '1'='1` no e-mail ou na senha não entra.
3. **Hash fictício para usuário inexistente** — o tempo de
   resposta é igual ao de senha errada, então ninguém descobre
   quais e-mails estão cadastrados medindo o relógio
   (ataque de temporização).
4. **Limite de tentativas** — 5 falhas seguidas bloqueiam a
   conta por 5 minutos: freio contra força bruta e automação.

## Como rodar

Requer PHP com a extensão `pdo_sqlite` (banco de demonstração
em memória).

```bash
php autenticacao_segura.php
```

A demonstração cadastra um usuário e testa: senha correta
(entra), senha errada, bypass `' OR '1'='1` no e-mail e na
senha, usuário inexistente e força bruta — tudo negado,
inclusive a senha correta durante o bloqueio.
