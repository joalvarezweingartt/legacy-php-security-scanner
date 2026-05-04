.PHONY: test stan lint fix clean setup

setup: ## Install dependencies
	composer install

test: ## Run tests
	vendor/bin/pest

stan: ## PHPStan analysis
	vendor/bin/phpstan analyse src --level max

lint: ## Check code style
	vendor/bin/php-cs-fixer fix src --dry-run

fix: ## Fix code style
	vendor/bin/php-cs-fixer fix src

clean: ## Clean up
	rm -rf vendor/ composer.lock

help: ## Show help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'
