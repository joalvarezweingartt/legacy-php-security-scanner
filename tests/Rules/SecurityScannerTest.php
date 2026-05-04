<?php

declare(strict_types=1);

use Neuraldev\PhpSecurityScanner\Rules\SecurityScanner;
use Neuraldev\PhpSecurityScanner\Rules\Severity;

beforeEach(function () {
    $this->scanner = new SecurityScanner();
    $this->fixturesDir = __DIR__ . '/../fixtures';
});

test('detects unserialize on user input', function () {
    $fixture = $this->fixturesDir . '/vulnerable_code.php';

    if (!file_exists($fixture)) {
        $this->markTestSkipped('Fixture not found');
    }

    $issues = $this->scanner->scanFile($fixture);

    $unserializeIssues = array_filter(
        $issues,
        fn($i) => str_contains($i->title, 'Unserialize')
    );

    expect($unserializeIssues)->not->toBeEmpty();
    expect($unserializeIssues[0]->severity)->toBe(Severity::Critical);
});

test('detects eval with user input', function () {
    $fixture = $this->fixturesDir . '/vulnerable_code.php';

    if (!file_exists($fixture)) {
        $this->markTestSkipped('Fixture not found');
    }

    $issues = $this->scanner->scanFile($fixture);

    $evalIssues = array_filter(
        $issues,
        fn($i) => str_contains($i->title, 'eval')
    );

    expect($evalIssues)->not->toBeEmpty();
    expect($evalIssues[0]->severity)->toBe(Severity::Critical);
});

test('detects mysql_query usage', function () {
    $fixture = $this->fixturesDir . '/vulnerable_code.php';

    if (!file_exists($fixture)) {
        $this->markTestSkipped('Fixture not found');
    }

    $issues = $this->scanner->scanFile($fixture);

    $mysqlIssues = array_filter(
        $issues,
        fn($i) => str_contains($i->title, 'MySQL')
    );

    expect($mysqlIssues)->not->toBeEmpty();
    expect($mysqlIssues[0]->severity)->toBe(Severity::High);
});

test('detects md5 for passwords', function () {
    $fixture = $this->fixturesDir . '/vulnerable_code.php';

    if (!file_exists($fixture)) {
        $this->markTestSkipped('Fixture not found');
    }

    $issues = $this->scanner->scanFile($fixture);

    $md5Issues = array_filter(
        $issues,
        fn($i) => str_contains($i->title, 'password hashing')
    );

    expect($md5Issues)->not->toBeEmpty();
});

test('clean file returns no issues', function () {
    $fixture = $this->fixturesDir . '/clean_code.php';

    if (!file_exists($fixture)) {
        $this->markTestSkipped('Fixture not found');
    }

    $issues = $this->scanner->scanFile($fixture);

    expect($issues)->toBeEmpty();
});

test('counts severity correctly', function () {
    $fixture = $this->fixturesDir . '/vulnerable_code.php';

    if (!file_exists($fixture)) {
        $this->markTestSkipped('Fixture not found');
    }

    $issues = $this->scanner->scanFile($fixture);
    $counts = $this->scanner->countBySeverity($issues);

    expect($counts)->toHaveKeys(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
});
