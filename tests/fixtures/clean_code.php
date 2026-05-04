<?php
/**
 * Clean PHP code (test fixture).
 * Contains no security issues.
 */

function safeLogin(string $username, string $password): ?array
{
    try {
        $pdo = new PDO('mysql:host=localhost;dbname=app_db', 'user', 'pass', [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        ]);

        $stmt = $pdo->prepare(
            'SELECT * FROM users WHERE username = :username'
        );
        $stmt->execute(['username' => $username]);

        $user = $stmt->fetch(PDO::FETCH_ASSOC);

        if ($user && password_verify($password, $user['password'])) {
            return $user;
        }

        return null;
    } catch (PDOException $e) {
        error_log('Login error: ' . $e->getMessage());
        return null;
    }
}

function safeHash(string $password): string
{
    return password_hash($password, PASSWORD_BCRYPT);
}
