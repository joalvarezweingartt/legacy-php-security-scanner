<?php

declare(strict_types=1);

namespace Neuraldev\PhpSecurityScanner\Command;

use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Neuraldev\PhpSecurityScanner\Rules\SecurityScanner;
use Neuraldev\PhpSecurityScanner\Rules\Severity;
use Neuraldev\PhpSecurityScanner\Report\HtmlReportGenerator;

class ScanCommand extends Command
{
    protected static $defaultName = 'scan';

    protected function configure(): void
    {
        $this
            ->setDescription('Scan legacy PHP code for security vulnerabilities')
            ->addArgument('path', InputArgument::REQUIRED, 'File or directory to scan')
            ->addOption('min-severity', null, InputOption::VALUE_REQUIRED, 'Minimum severity: critical, high, medium, low', 'low')
            ->addOption('report', null, InputOption::VALUE_REQUIRED, 'Generate HTML report');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $path = $input->getArgument('path');
        $minSeverity = $this->parseSeverity($input->getOption('min-severity'));
        $scanner = new SecurityScanner();

        $io->title('🔍 Legacy PHP Security Scanner');

        // Scan
        $io->section('Scanning...');

        if (is_file($path)) {
            $issues = $scanner->scanFile($path);
        } elseif (is_dir($path)) {
            $issues = $scanner->scanDirectory($path);
        } else {
            $io->error("Path not found: {$path}");
            return Command::FAILURE;
        }

        // Filter by severity
        $severityOrder = [Severity::Critical, Severity::High, Severity::Medium, Severity::Low];
        $minIdx = array_search($minSeverity, $severityOrder, true);

        $filtered = array_filter($issues, function ($issue) use ($severityOrder, $minIdx) {
            return array_search($issue->severity, $severityOrder, true) >= $minIdx;
        });

        // Summary
        $counts = $scanner->countBySeverity($issues);
        $total = count($issues);

        $io->section('📊 Summary');
        $io->listing([
            "Files scanned: " . (is_dir($path) ? $this->countPhpFiles($path) : 1),
            "Issues found: {$total}",
            "  🔴 Critical: {$counts['CRITICAL']}",
            "  🔴 High:     {$counts['HIGH']}",
            "  🟡 Medium:   {$counts['MEDIUM']}",
            "  🟢 Low:      {$counts['LOW']}",
        ]);

        // Display issues
        if (empty($filtered)) {
            $io->success('No security issues found!');
        } else {
            $io->section('🔍 Detected Issues');

            foreach ($this->groupBySeverity($filtered) as $severity => $grouped) {
                $color = match ($severity) {
                    'CRITICAL' => 'red',
                    'HIGH' => 'red',
                    'MEDIUM' => 'yellow',
                    default => 'green',
                };

                $io->writeln("<fg={$color};options=bold>{$severity}</>");
                foreach ($grouped as $issue) {
                    $shortFile = str_replace(getcwd(), '.', $issue->file);
                    $io->writeln("  {$shortFile}:{$issue->line} — {$issue->title}");
                    $io->writeln("    {$issue->description}");
                    $io->writeln("    → {$issue->remediation}");
                }
                $io->writeln('');
            }
        }

        // HTML report
        if ($reportPath = $input->getOption('report')) {
            $generator = new HtmlReportGenerator();
            $generator->generate($issues, $reportPath);
            $io->success("Report generated: {$reportPath}");
        }

        return Command::SUCCESS;
    }

    private function parseSeverity(string $value): Severity
    {
        return match (strtolower($value)) {
            'critical' => Severity::Critical,
            'high' => Severity::High,
            'medium' => Severity::Medium,
            'low' => Severity::Low,
            default => Severity::Low,
        };
    }

    private function countPhpFiles(string $dir): int
    {
        $count = 0;
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($dir, \RecursiveDirectoryIterator::SKIP_DOTS)
        );
        foreach ($iterator as $file) {
            if ($file->getExtension() === 'php') {
                $count++;
            }
        }
        return $count;
    }

    /**
     * @param array $issues
     * @return array<string, array>
     */
    private function groupBySeverity(array $issues): array
    {
        $grouped = [];
        foreach ($issues as $issue) {
            $grouped[$issue->severity->value][] = $issue;
        }

        $order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
        uksort($grouped, function ($a, $b) use ($order) {
            return array_search($a, $order) <=> array_search($b, $order);
        });

        return $grouped;
    }
}
