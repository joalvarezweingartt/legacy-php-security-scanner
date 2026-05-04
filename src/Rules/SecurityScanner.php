<?php

declare(strict_types=1);

namespace Neuraldev\PhpSecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use PhpParser\ParserFactory;

/**
 * Severity levels for security issues.
 */
enum Severity: string
{
    case Critical = 'CRITICAL';
    case High = 'HIGH';
    case Medium = 'MEDIUM';
    case Low = 'LOW';
}

/**
 * A single security issue found during analysis.
 */
readonly class SecurityIssue
{
    public function __construct(
        public string $file,
        public int $line,
        public Severity $severity,
        public string $title,
        public string $description,
        public string $remediation,
    ) {}
}

/**
 * Main scanner that runs all detection rules on a PHP codebase.
 */
class SecurityScanner
{
    /** @var SecurityIssue[] */
    private array $issues = [];

    /**
     * Scan a single PHP file for security vulnerabilities.
     *
     * @return SecurityIssue[]
     */
    public function scanFile(string $filePath): array
    {
        if (!file_exists($filePath)) {
            throw new \RuntimeException("File not found: {$filePath}");
        }

        $code = file_get_contents($filePath);
        if ($code === false) {
            throw new \RuntimeException("Cannot read file: {$filePath}");
        }

        $parser = (new ParserFactory())->createForNewestSupportedVersion();

        try {
            $ast = $parser->parse($code);
        } catch (\PhpParser\Error $e) {
            throw new \RuntimeException("Parse error in {$filePath}: " . $e->getMessage());
        }

        if ($ast === null) {
            return [];
        }

        $this->issues = [];

        $traverser = new NodeTraverser();
        $traverser->addVisitor($this->createUnserializeVisitor($filePath));
        $traverser->addVisitor($this->createEvalVisitor($filePath));
        $traverser->addVisitor($this->createMysqlQueryVisitor($filePath));
        $traverser->addVisitor($this->createMd5PasswordVisitor($filePath));
        $traverser->addVisitor($this->createExtractVisitor($filePath));
        $traverser->addVisitor($this->createPregReplaceEVisitor($filePath));

        $traverser->traverse($ast);

        return $this->issues;
    }

    /**
     * Scan an entire directory recursively.
     *
     * @return SecurityIssue[]
     */
    public function scanDirectory(string $dirPath): array
    {
        $allIssues = [];
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dirPath, \RecursiveDirectoryIterator::SKIP_DOTS)
        );

        foreach ($iterator as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }

            try {
                $issues = $this->scanFile($file->getPathname());
                $allIssues = array_merge($allIssues, $issues);
            } catch (\RuntimeException) {
                // Skip unparseable files
                continue;
            }
        }

        return $allIssues;
    }

    /**
     * Count issues by severity.
     *
     * @return array<string, int>
     */
    public function countBySeverity(array $issues): array
    {
        $counts = [
            'CRITICAL' => 0,
            'HIGH' => 0,
            'MEDIUM' => 0,
            'LOW' => 0,
        ];

        foreach ($issues as $issue) {
            $counts[$issue->severity->value]++;
        }

        return $counts;
    }

    // ─── Detection Rules ─────────────────────────────────────────────

    /**
     * Rule 1: Detect unserialize() on user input (CRITICAL — RCE).
     */
    private function createUnserializeVisitor(string $filePath): NodeVisitorAbstract
    {
        return new class($filePath, $this->issues) extends NodeVisitorAbstract {
            public function __construct(
                private string $file,
                private array &$issues,
            ) {}

            public function leaveNode(Node $node): void
            {
                if ($node instanceof Node\Expr\FuncCall
                    && $node->name instanceof Node\Name
                    && strtolower($node->name->toString()) === 'unserialize'
                    && isset($node->args[0])
                ) {
                    $arg = $node->args[0]->value;
                    if ($arg instanceof Node\Expr\Variable
                        && in_array($arg->name, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES'], true)
                    ) {
                        $this->issues[] = new SecurityIssue(
                            file: $this->file,
                            line: $node->getLine(),
                            severity: Severity::Critical,
                            title: 'Unserialize on user input',
                            description: "unserialize() called with \${$arg->name} — Remote Code Execution risk",
                            remediation: 'Use json_decode() instead, or implement HMAC verification for serialized data',
                        );
                    }
                }
            }
        };
    }

    /**
     * Rule 2: Detect eval() with user input (CRITICAL — Code Injection).
     */
    private function createEvalVisitor(string $filePath): NodeVisitorAbstract
    {
        return new class($filePath, $this->issues) extends NodeVisitorAbstract {
            public function __construct(
                private string $file,
                private array &$issues,
            ) {}

            public function leaveNode(Node $node): void
            {
                if ($node instanceof Node\Expr\Eval_) {
                    $expr = $node->expr;
                    $userInput = false;

                    if ($expr instanceof Node\Expr\Variable
                        && in_array($expr->name, ['_GET', '_POST', '_REQUEST', '_SERVER'], true)
                    ) {
                        $userInput = true;
                    } elseif ($expr instanceof Node\Expr\FuncCall
                        && $expr->name instanceof Node\Name
                        && in_array(strtolower($expr->name->toString()), ['file_get_contents', 'fgets'], true)
                    ) {
                        $userInput = true;
                    }

                    if ($userInput) {
                        $this->issues[] = new SecurityIssue(
                            file: $this->file,
                            line: $node->getLine(),
                            severity: Severity::Critical,
                            title: 'eval() with user input',
                            description: 'eval() receives data from external source — Code Injection risk',
                            remediation: 'Avoid eval() entirely. Use call_user_func() or lookup tables instead.',
                        );
                    }
                }
            }
        };
    }

    /**
     * Rule 3: Detect mysql_query() with unsanitized input (HIGH — SQLi).
     */
    private function createMysqlQueryVisitor(string $filePath): NodeVisitorAbstract
    {
        return new class($filePath, $this->issues) extends NodeVisitorAbstract {
            public function __construct(
                private string $file,
                private array &$issues,
            ) {}

            public function leaveNode(Node $node): void
            {
                if ($node instanceof Node\Expr\FuncCall
                    && $node->name instanceof Node\Name
                ) {
                    $func = strtolower($node->name->toString());
                    if (in_array($func, ['mysql_query', 'mysqli_query', 'mysql_db_query'], true)) {
                        $this->issues[] = new SecurityIssue(
                            file: $this->file,
                            line: $node->getLine(),
                            severity: Severity::High,
                            title: 'Legacy MySQL query function',
                            description: "{$func}() detected — potential SQL injection if input is not sanitized",
                            remediation: 'Migrate to PDO prepared statements with parameterized queries',
                        );
                    }
                }
            }
        };
    }

    /**
     * Rule 4: Detect md5()/sha1() for password hashing (HIGH — Auth bypass).
     */
    private function createMd5PasswordVisitor(string $filePath): NodeVisitorAbstract
    {
        return new class($filePath, $this->issues) extends NodeVisitorAbstract {
            public function __construct(
                private string $file,
                private array &$issues,
            ) {}

            public function leaveNode(Node $node): void
            {
                if ($node instanceof Node\Expr\FuncCall
                    && $node->name instanceof Node\Name
                    && in_array(strtolower($node->name->toString()), ['md5', 'sha1', 'sha1_file', 'md5_file'], true)
                ) {
                    $this->issues[] = new SecurityIssue(
                        file: $this->file,
                        line: $node->getLine(),
                        severity: Severity::High,
                        title: 'Weak password hashing',
                        description: "{$node->name->toString()}() used — not suitable for password storage",
                        remediation: 'Use password_hash() with PASSWORD_BCRYPT or PASSWORD_ARGON2ID',
                    );
                }
            }
        };
    }

    /**
     * Rule 5: Detect extract() on superglobals (MEDIUM — Variable injection).
     */
    private function createExtractVisitor(string $filePath): NodeVisitorAbstract
    {
        return new class($filePath, $this->issues) extends NodeVisitorAbstract {
            public function __construct(
                private string $file,
                private array &$issues,
            ) {}

            public function leaveNode(Node $node): void
            {
                if ($node instanceof Node\Expr\FuncCall
                    && $node->name instanceof Node\Name
                    && strtolower($node->name->toString()) === 'extract'
                    && isset($node->args[0])
                ) {
                    $arg = $node->args[0]->value;
                    if ($arg instanceof Node\Expr\Variable
                        && in_array($arg->name, ['_GET', '_POST', '_REQUEST', '_FILES'], true)
                    ) {
                        $this->issues[] = new SecurityIssue(
                            file: $this->file,
                            line: $node->getLine(),
                            severity: Severity::Medium,
                            title: 'extract() on user input',
                            description: "extract(\${$arg->name}) — allows variable injection",
                            remediation: 'Use explicit variable assignment instead of extract()',
                        );
                    }
                }
            }
        };
    }

    /**
     * Rule 6: Detect preg_replace() with /e modifier (CRITICAL — Code Injection).
     */
    private function createPregReplaceEVisitor(string $filePath): NodeVisitorAbstract
    {
        return new class($filePath, $this->issues) extends NodeVisitorAbstract {
            public function __construct(
                private string $file,
                private array &$issues,
            ) {}

            public function leaveNode(Node $node): void
            {
                if ($node instanceof Node\Expr\FuncCall
                    && $node->name instanceof Node\Name
                    && strtolower($node->name->toString()) === 'preg_replace'
                    && isset($node->args[0])
                ) {
                    $pattern = $node->args[0]->value;
                    if ($pattern instanceof Node\Expr\Array_
                        || $pattern instanceof Node\Scalar\String_) {
                        $patternStr = $pattern instanceof Node\Scalar\String_
                            ? $pattern->value
                            : '';

                        if (str_contains($patternStr, 'e')) {
                            $this->issues[] = new SecurityIssue(
                                file: $this->file,
                                line: $node->getLine(),
                                severity: Severity::Critical,
                                title: 'preg_replace() with /e modifier',
                                description: 'preg_replace() with /e modifier — allows code injection',
                                remediation: 'Use preg_replace_callback() instead of the /e modifier',
                            );
                        }
                    }
                }
            }
        };
    }
}
