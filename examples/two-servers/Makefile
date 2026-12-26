# Everything for the two servers, from the folder that has dns/ or proxy/ in it:
#   make up dns
# "make" alone lists the rest. Without "dns" or "proxy", it is the one that has a
# .env here.

SHELL := bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help
.NOTPARALLEL:
MAKEFLAGS += --no-print-directory

SERVERS := dns proxy
PASSES := passes enforce relax
ACTIONS := setup check up down restart status logs update back backup panel code why $(PASSES)
.PHONY: help proxy-only $(ACTIONS) $(SERVERS)

CONFIG := /etc/routedns-rs/config.toml
HERE := $(CURDIR)

# Only what was written behind the command, not what the shell has by that name.
given = $(if $(filter command%,$(origin $1)),$($1))

SERVER := $(filter $(SERVERS),$(MAKECMDGOALS))
ifeq ($(SERVER),)
SERVER := $(patsubst %/.env,%,$(wildcard $(SERVERS:%=%/.env)))
endif

ifneq ($(filter $(ACTIONS),$(MAKECMDGOALS)),)
ifneq ($(words $(SERVER)),1)
$(error Which server? For example: make $(firstword $(filter $(ACTIONS),$(MAKECMDGOALS))) dns)
endif
ifeq ($(wildcard $(SERVER)/docker-compose.yml),)
$(error There is no $(SERVER)/docker-compose.yml here)
endif
ifeq ($(filter setup,$(MAKECMDGOALS))$(wildcard $(SERVER)/.env),)
$(error There is no $(SERVER)/.env yet, start with: make setup $(SERVER))
endif
endif

in = cd $(SERVER) &&
compose = $(in) docker compose
last-lines = { docker compose logs --no-log-prefix --tail 15 $(SERVER); exit 1; }

# $(call api,METHOD,PATH,BODY). The key isn't among the arguments of curl, which
# others on this machine can see.
define api
@$(in) value() { sed -n "s/^$$1=//p" .env | tail -1 | tr -d "\"'"; }; \
url=http://127.0.0.1:8443; \
[ $(SERVER) = proxy ] || url="https://api.$$(value ZONE):8443"; \
curl -sS --fail-with-body --noproxy '*' -X $1 $(if $3,-d '$3') \
	--resolve "api.$$(value ZONE):8443:127.0.0.1" \
	-H @<(printf 'X-API-Key: %s\n' "$$(value ADMIN_KEY)") "$$url/api/v1/$2" \
	| { if command -v jq > /dev/null; then jq .; else cat; echo; fi; }
endef

help:
	@echo 'make up dns         Start it, also after a change of .env'
	@echo 'make up proxy       The same on the proxy server. All of these work with both:'
	@echo
	@echo 'make setup dns      Make .env, to fill in before the first start'
	@echo 'make check dns      Whether .env and config.toml are right. Changes nothing'
	@echo 'make down dns       Stop it. The data stays'
	@echo 'make restart dns    Start it anew, after a change of config.toml'
	@echo 'make status dns     Whether it runs, and which version'
	@echo 'make logs dns       Follow the log, until Ctrl+C'
	@echo
	@echo 'make update dns     To the last release, or with VERSION=v1.2.3'
	@echo 'make back dns       To the version before the last update'
	@echo 'make backup dns     Save the data to dns/backup/'
	@echo
	@echo 'make panel dns PANEL=panel.example.com API=dns-api.example.com'
	@echo '                    Connect it with the web panel'
	@echo 'make code dns       A new setup code for the panel, if the password is lost'
	@echo 'make why dns CODE=482913'
	@echo '                    Why it does not work for a customer. Also with IP=...'
	@echo
	@echo 'make passes proxy   Who has a pass, and who came without'
	@echo 'make enforce proxy  Only let customers through'
	@echo 'make relax proxy    Let everyone through again, and only note who has no pass'

$(SERVERS):
	@$(if $(filter $(ACTIONS),$(MAKECMDGOALS)),:,echo 'And what to do? For example: make up $@'; exit 1)

# Never replaces a .env that is there.
setup:
	@$(in) if [ -e .env ]; then echo '$(SERVER)/.env is there already'; exit; fi; \
	(umask 077; sed "s/^ADMIN_KEY=$$/ADMIN_KEY=$$(openssl rand -hex 32)/" .env.example > .env); \
	echo 'Fill in $(SERVER)/.env, only ADMIN_KEY is done:  nano $(SERVER)/.env'; \
	echo "LINK_SECRET has to be the same on both servers. A new one: $$(openssl rand -hex 32)"; \
	[ $(SERVER) = proxy ] || echo 'Put fullchain.pem and privkey.pem into dns/certs/, see README.md'; \
	echo 'Then: make up $(SERVER)'

check:
	@$(compose) config --quiet
	@$(compose) run --rm --no-deps -T $(SERVER) --check $(CONFIG)

up:
	@$(compose) up -d --wait || $(last-lines)
	@$(compose) ps

down:
	@$(compose) --profile panel down

restart: check
	@$(compose) up -d --force-recreate --wait || $(last-lines)
	@$(compose) ps

status:
	@$(compose) ps
	@$(compose) exec -T $(SERVER) /routedns-rs --version

logs:
	@$(compose) logs -f --tail 100

update:
	@$(in) '$(HERE)/update.sh' $(call given,VERSION)

back:
	@$(in) '$(HERE)/update.sh' --back

# While it runs. The database of the panel isn't in it, as that changes all the
# time. The backups of update.sh have it.
backup:
	@$(in) umask 077; mkdir -p backup; file="backup/data-$$(date +%Y%m%d-%H%M%S).tgz"; \
	docker run --rm --network none -v routedns-$(SERVER)_data:/data:ro alpine:3 \
		tar czf - --exclude './panel.db*' -C /data . > "$$file.part"; \
	mv "$$file.part" "$$file"; \
	echo "$(SERVER)/$$file has the data of customers, keep it secret"

panel:
	@$(in) '$(HERE)/panel.sh' --panel '$(call given,PANEL)' --api '$(call given,API)'

code:
	@$(compose) exec -T $(SERVER) /routedns-rs --reset-panel $(CONFIG)

why:
	@[[ '$(call given,CODE)' =~ ^[A-Za-z0-9-]+$$ ]] || { echo 'Which customer? make why $(SERVER) CODE=482913'; exit 1; }
	$(call api,GET,tenants/$(call given,CODE)/diagnose$(if $(call given,IP),?ip=$(call given,IP)))

$(PASSES): proxy-only
proxy-only:
	@[ $(SERVER) = proxy ] || { echo 'Only the proxy server has passes'; exit 1; }

passes:
	$(call api,GET,passes)

enforce:
	$(call api,PATCH,passes,{"mode": "enforce"})

relax:
	$(call api,PATCH,passes,{"mode": "log"})
