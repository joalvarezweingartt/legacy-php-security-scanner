<?php
/**
 * Intentionally vulnerable PHP code (test fixture).
 * Contains security issues for the scanner to detect.
 */

// ─── CRITICAL: unserialize on user input ───
function unsafeUnserialize(): void
{
    $data = unserialize($_GET['data']);
    echo $data;
}

// ─── CRITICAL: eval with user input ───
function unsafeEval(): void
{
    eval($_POST['code']);
}

// ─── CRITICAL: preg_replace /e modifier ───
function unsafePregReplace(): void
{
    $input = 'some input';
    $result = preg_replace('/pattern/e', $input, 'subject');
}

// ─── HIGH: mysql_query with unsanitized input ───
function legacyQuery(): void
{
    $conn = mysql_connect('localhost', 'user', 'pass');
    mysql_select_db('app_db', $conn);

    $sql = "SELECT * FROM users WHERE id = " . $_GET['id'];
    $result = mysql_query($sql, $conn);

    while ($row = mysql_fetch_assoc($result)) {
        echo $row['username'];
    }
}

// ─── HIGH: md5 for password hashing ───
function weakPasswordHash(string $password): string
{
    return md5($password);
}

// ─── MEDIUM: extract on user input ───
function unsafeExtract(): void
{
    extract($_POST);
    echo $username;
}

// ─── MEDIUM: sha1 for password hashing ───
function weakSha1(string $password): string
{
    return sha1($password);
}
