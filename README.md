# Lab SOC : détecter et bloquer une attaque brute-force SSH avec Wazuh

![Wazuh](https://img.shields.io/badge/Wazuh-4.14.9-005571)
![Ubuntu](https://img.shields.io/badge/Ubuntu-24.04_LTS-E95420)
![Windows](https://img.shields.io/badge/Windows-10-0078D4)
![Kali](https://img.shields.io/badge/Kali-attaquant-557C94)
![MITRE](https://img.shields.io/badge/MITRE_ATT%26CK-mapping-red)

Lab personnel de détection et de réponse à incident : un serveur **Wazuh** supervise deux postes (Ubuntu et Windows), une machine **Kali** joue l'attaquant, et je suis le parcours complet d'une alerte, de la ligne de log brute jusqu'à la technique **MITRE ATT&CK** et au blocage automatique de l'IP source.

**En résumé** : déploiement de 2 agents, génération d'échecs d'authentification, analyse des alertes et des règles déclenchées, cartographie MITRE, puis configuration d'une réponse active (`firewall-drop`).

---

## Sommaire

1. [Objectifs](#1-objectifs)
2. [Architecture](#2-architecture)
3. [Comment fonctionne Wazuh](#3-comment-fonctionne-wazuh)
4. [Mise en place](#4-mise-en-place)
5. [Scénarios d'attaque et observations](#5-scénarios-dattaque-et-observations)
6. [Cartographie MITRE ATT&CK](#6-cartographie-mitre-attck)
7. [Réponse active : bloquer l'attaquant](#7-réponse-active--bloquer-lattaquant)
8. [Analyse critique et pistes d'amélioration](#8-analyse-critique-et-pistes-damélioration)
9. [Compétences démontrées](#9-compétences-démontrées)
10. [Avertissement](#10-avertissement)

---

## 1. Objectifs

- Comprendre le chemin d'un événement dans un SIEM/XDR : **collecte → décodage → règle → alerte → investigation → réponse**.
- Savoir lire une alerte Wazuh : `rule.id`, `rule.level`, `rule.description`, agent source.
- Relier des alertes techniques à une **tactique et une technique MITRE ATT&CK**.
- Mettre en place une **réponse active** automatique et comprendre ses risques.

## 2. Architecture

```mermaid
flowchart LR
  K["Kali (attaquant)<br/>192.168.198.10"] -- "SSH : tentatives de connexion" --> L["agent-linux<br/>Ubuntu 24.04.3 LTS<br/>192.168.198.15"]
  W["DESKTOP-8AJ1E7K<br/>Windows 10 Home<br/>192.168.198.14"]
  L -- "événements" --> S["wazuh-server (manager 4.14.9)<br/>192.168.198.13"]
  W -- "événements" --> S
  S -- "active response : firewall-drop" --> L
  A["Analyste (navigateur)"] -- "dashboard HTTPS" --> S
```

| Machine | Rôle | OS | IP | Agent |
|---|---|---|---|---|
| `wazuh-server` | Manager et dashboard | n/a | 192.168.198.13 | n/a |
| `agent-linux` | Cible Linux, serveur SSH | Ubuntu 24.04.3 LTS | 192.168.198.15 | 002 |
| `DESKTOP-8AJ1E7K` | Cible Windows | Windows 10 Home (build 19045) | 192.168.198.14 | 001 |
| `kali` | Attaquant | Kali Linux | 192.168.198.10 | n/a |

Les quatre machines sont des VM sur le même réseau 192.168.198.0/24, isolé d'Internet pour les attaques.

## 3. Comment fonctionne Wazuh

Ce que j'ai retenu du fonctionnement, étape par étape :

1. **Collecte** : l'*agent* installé sur chaque poste lit les journaux locaux (journaux d'authentification sous Linux, canal *Sécurité* de l'Observateur d'événements sous Windows) et surveille d'autres sources (intégrité des fichiers, configuration).
2. **Transport** : l'agent envoie ces événements au *manager* (le serveur Wazuh), dont il connaît l'adresse grâce à la variable `WAZUH_MANAGER` renseignée à l'installation.
3. **Décodage** : le manager extrait des champs exploitables (utilisateur, IP source, port, type de connexion…) grâce à des *décodeurs*.
4. **Corrélation** : chaque événement est comparé à des *règles*. Une règle correspondante produit une **alerte** avec un identifiant (`rule.id`) et un **niveau de 0 à 15**.
5. **Visualisation** : les alertes sont indexées et consultables dans le dashboard (Threat Hunting, MITRE ATT&CK, etc.).
6. **Réponse** : une *active response* peut exécuter un script sur l'agent quand une règle précise se déclenche, par exemple bloquer une IP avec le pare-feu.

Le dashboard classe les alertes par niveau de sévérité :

| Sévérité | Niveaux de règle |
|---|---|
| Critique | 15 et plus |
| Élevée | 12 à 14 |
| Moyenne | 7 à 11 |
| Faible | 0 à 6 |

Conséquence importante : **un échec de connexion isolé est une alerte de niveau 5 (faible)**. Ce qui rend une attaque visible, c'est la répétition et la corrélation.

## 4. Mise en place

### 4.1 État initial

Le serveur est en place mais aucun agent n'est enregistré : le dashboard le signale et ne remonte que quelques alertes propres au serveur.

![Vue d'ensemble avant le déploiement des agents](docs/images/01-overview-avant-agents.png)

### 4.2 Agent Windows

Depuis le dashboard (*Endpoints > Deploy new agent*), je choisis le paquet **MSI Windows** et j'indique l'adresse du serveur `192.168.198.13`. L'assistant génère la commande d'installation à exécuter sur le poste.

![Assistant de déploiement, paquet Windows](docs/images/02-deploy-agent-windows.png)

L'agent apparaît ensuite dans la liste (ID 001), d'abord avec le statut `disconnected`, avant le démarrage du service.

![Agent Windows enregistré](docs/images/03-agent-windows-enregistre.png)

### 4.3 Agent Linux

Même principe, avec le paquet **DEB amd64** adapté à Ubuntu :

![Assistant de déploiement, paquet Linux](docs/images/06-deploy-agent-linux.png)

```bash
sudo wget https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.9-1_amd64.deb \
 && sudo WAZUH_MANAGER='192.168.198.13' WAZUH_AGENT_NAME='agent-linux' dpkg -i ./wazuh-agent_4.14.9-1_amd64.deb

sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl start wazuh-agent
```

![Installation de l'agent Linux](docs/images/07-install-agent-linux.png)

> Erreur rencontrée : j'avais tapé `deamon-reload` au lieu de `daemon-reload`. `systemctl` a proposé la bonne commande.

### 4.4 Vérification

Les deux agents sont `active`, dans le groupe `default`, version 4.14.9.

![Les deux agents actifs](docs/images/08-agents-actifs.png)

## 5. Scénarios d'attaque et observations

### 5.1 Linux : tentatives de connexion SSH depuis Kali

Depuis Kali, je tente de me connecter en SSH à `agent-linux` avec de mauvais mots de passe, puis avec le bon.

![Tentatives SSH depuis Kali](docs/images/09-ssh-depuis-kali.png)

Wazuh remonte l'enchaînement dans *Threat Hunting* (312 alertes sur 24 h pour cet agent) :

![Alertes de l'agent Linux](docs/images/10-alertes-linux.png)

Chronologie reconstituée à partir des alertes (25 octobre 2026) :

| Heure | Règle | Niveau | Ce que ça signifie |
|---|---|---|---|
| 17:06:50 à 17:07:02 | 5710 | 5 | Tentatives avec un **utilisateur inexistant** (énumération) |
| 17:06:52 | 5503 | 5 | PAM : échec de connexion |
| 17:07:04 | 2502 | **10** | « L'utilisateur a raté son mot de passe plus d'une fois » |
| 17:08:52 à 17:09:00 | 5760 | 5 | sshd : **authentification échouée** (3 mots de passe incorrects) |
| 17:09:02 | 2502 | **10** | Même règle de répétition, à nouveau déclenchée |
| 17:09:12 | 5715 | 3 | sshd : **authentification réussie** |
| 17:09:12 | 5501 | 3 | PAM : ouverture de session |
| 17:10:18 | 5502 | 3 | PAM : fermeture de session |

Ce que ça m'apprend :
- Une même action produit **plusieurs alertes de sources différentes** (sshd, PAM, syslog) : il faut savoir les regrouper pour raconter l'incident.
- La règle **2502 (niveau 10)** est celle qui franchit le seuil « moyenne » grâce à la répétition des échecs.
- La séquence *échecs puis succès* depuis la même IP est le signe type d'un compte compromis par devinette de mot de passe : c'est ce qu'un analyste SOC cherche en premier.

### 5.2 Windows : échecs d'ouverture de session

Sur le poste Windows, je génère des échecs d'authentification avec un compte inexistant (`TestUser`). Windows journalise l'événement **4625** dans le journal *Sécurité* :

![Événement 4625 dans l'Observateur d'événements](docs/images/05-event-viewer-4625.png)

Champs utiles à retenir :
- **Type d'ouverture de session 3** : connexion réseau.
- **État `0xC000006D`** : échec d'ouverture de session ; **sous-état `0xC000006A`** : mot de passe incorrect.
- **Adresse source `127.0.0.1`** : ces tentatives viennent du poste lui-même.

Wazuh crée **deux alertes par échec**, une règle générique et une règle spécifique :

| Règle | Niveau | Description |
|---|---|---|
| 60104 | 5 | Windows audit failure event |
| 60122 | 5 | Logon Failure - Unknown user or bad password |

![Alertes Windows dans Threat Hunting](docs/images/04-evenements-windows.png)

Le tableau de bord de l'agent résume la situation sur 24 h : 505 alertes au total, **0 alerte de niveau 12 ou plus**, 6 échecs et 15 réussites d'authentification.

![Dashboard de l'agent Windows](docs/images/13-dashboard-windows.png)

On y voit aussi du **bruit légitime** (par exemple la règle 60642 sur le service de protection logicielle, ou 60646 sur l'activation de licence) : une partie du travail d'analyse consiste à écarter ce qui n'est pas une attaque.

## 6. Cartographie MITRE ATT&CK

Wazuh associe automatiquement les règles à des techniques ATT&CK. Le dashboard *MITRE ATT&CK* montre un pic d'alertes au moment de l'attaque SSH et le détail par technique et par agent :

![Dashboard MITRE ATT&CK](docs/images/12-mitre-attack.png)

| Tactique | Technique | Lien avec le lab |
|---|---|---|
| Credential Access | Brute Force (T1110), Password Guessing (T1110.001) | Échecs répétés de mot de passe sur SSH |
| Lateral Movement | Remote Services : SSH (T1021.004) | Accès SSH distant vers `agent-linux` |
| Initial Access / Persistence | Valid Accounts (T1078) | Connexion réussie avec un compte valide après les échecs |
| Privilege Escalation | Sudo and Sudo Caching (T1548.003) | Usage de `sudo`, à trier entre administration légitime et abus |

Les agents `agent-linux`, `DESKTOP-8AJ1E7K` et `wazuh-server` apparaissent dans la répartition par agent : la plupart des alertes ATT&CK viennent de l'agent Linux, cible de l'attaque SSH.

## 7. Réponse active : bloquer l'attaquant

L'*active response* exécute un script sur l'agent quand une règle se déclenche. J'utilise la commande native `firewall-drop`, qui ajoute une règle de blocage sur l'IP source dans le pare-feu de l'agent.

Configuration dans `/var/ossec/etc/ossec.conf` du manager :

```xml
<active-response>
  <disabled>no</disabled>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>5760</rules_id>
  <timeout>180</timeout>
</active-response>
```

| Paramètre | Rôle |
|---|---|
| `command` | Script à lancer (`firewall-drop` bloque l'IP source) |
| `location` | Où l'exécuter : `local` = sur l'agent qui a généré l'alerte |
| `rules_id` | Règle qui déclenche la réponse (ici 5760, échec d'authentification sshd) |
| `timeout` | Durée du blocage en secondes ; l'IP est débloquée ensuite automatiquement |

![Bloc active-response dans ossec.conf](docs/images/11-active-response-config.png)

Après modification, redémarrer le manager :

```bash
sudo systemctl restart wazuh-manager
```

Pour vérifier le blocage sur l'agent pendant les 180 secondes :

```bash
sudo iptables -L -n | grep <IP_Kali>          # règle DROP présente
sudo tail /var/ossec/logs/active-responses.log  # trace de l'action
```

Depuis Kali, la connexion SSH vers `agent-linux` ne répond plus tant que le blocage est actif, puis redevient possible à l'expiration du délai.

<!--
Décommenter cette ligne une fois la capture ajoutée (iptables ou active-responses.log) :
![Preuve du blocage](docs/images/14-blocage.png)
-->

## 8. Analyse critique et pistes d'amélioration

**Ce que le lab montre**
- La détection repose sur des règles et sur la **répétition** : un événement isolé reste de faible niveau.
- La réponse automatique est efficace mais **dangereuse si mal réglée**.

**Limites et risques de ma configuration**
- La règle **5760** correspond à *un seul* échec d'authentification : un utilisateur légitime qui se trompe de mot de passe peut être bloqué 180 s. Il vaudrait mieux déclencher sur la règle de corrélation **5763** (plusieurs échecs rapprochés), qui reflète un vrai brute-force.
- Il faut prévoir une **liste blanche** (IP d'administration, poste d'analyse) pour ne pas se bloquer soi-même.
- Le blocage cible une seule IP : un attaquant qui change d'adresse le contourne.
- Aucune réponse active n'est configurée côté Windows.

**Pistes d'amélioration**
- Remplacer l'authentification par mot de passe par des **clés SSH** et désactiver `PasswordAuthentication`.
- Écrire une **règle personnalisée** (niveau plus élevé en cas d'échecs puis succès depuis la même IP).
- Ajouter des notifications (e-mail ou webhook) pour les alertes de niveau 10 et plus.
- Activer la surveillance d'intégrité des fichiers et l'évaluation de configuration (SCA) sur les agents.
- Comparer avec **fail2ban** : même résultat côté hôte, sans la visibilité centralisée du SIEM.

## 9. Compétences démontrées

- Déploiement et supervision d'un SIEM/XDR (Wazuh) avec agents Windows et Linux.
- Lecture et analyse de logs d'authentification (sshd, PAM, événement Windows 4625).
- Corrélation d'alertes, tri du bruit et reconstitution d'une chronologie d'incident.
- Cartographie de la détection sur MITRE ATT&CK.
- Configuration d'une réponse active et analyse de ses risques (faux positifs, auto-blocage).

## 10. Avertissement

Toutes les attaques ont été réalisées dans un **laboratoire isolé**, sur des machines virtuelles qui m'appartiennent. Ne reproduisez ces techniques que sur des systèmes dont vous êtes propriétaire ou pour lesquels vous disposez d'une autorisation écrite.

---

## Structure du dépôt

```text
.
├── README.md
└── docs/
    └── images/   # captures d'écran du lab
```

**Auteur** : ZEMAR Mohammed Saad, étudiant en MSc Management de la Cybersécurité (ECE Paris).
