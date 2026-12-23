# Ghost

[![CI](https://github.com/oumar180/Ghost/actions/workflows/ci.yml/badge.svg)](https://github.com/oumar180/Ghost/actions/workflows/ci.yml)

Ghost est une messagerie multi-utilisateurs chiffrée de bout en bout, en ligne de commande. Le serveur relaie les messages sans pouvoir les lire : tout le chiffrement se fait côté client.

> Projet d'apprentissage. Le protocole n'a pas été audité : n'utilisez pas Ghost pour protéger des échanges sensibles.

## Essayer

Python 3.11 ou plus récent est nécessaire.

```bash
git clone https://github.com/oumar180/Ghost.git
cd Ghost
pip install -e .
```

Ouvrez trois terminaux :

```bash
ghost-server
ghost alice
ghost bob
```

Écrivez un message et il part vers toutes les personnes connectées. `/msg bob salut` n'écrit qu'à bob, `/qui` affiche les empreintes, `/aide` liste le reste.

## Fonctionnement

```mermaid
sequenceDiagram
    participant A as Alice
    participant S as Serveur
    participant B as Bob
    S->>A: défi aléatoire
    A->>S: identité, clé éphémère, signatures
    S->>A: clés publiques de Bob
    S->>B: clés publiques d'Alice
    Note over A,B: chacun vérifie les signatures et calcule la clé de session
    A->>S: message chiffré pour Bob
    S->>B: même paquet, illisible pour le serveur
```

| Besoin | Choix |
|---|---|
| Identité | Ed25519, clé stockée chiffrée (scrypt et ChaCha20-Poly1305) |
| Échange de clés | X25519, nouvelle clé à chaque connexion, signée par l'identité |
| Dérivation | HKDF-SHA256, une clé par sens, liée aux noms et aux clés des deux côtés |
| Messages | ChaCha20-Poly1305, compteur contre le rejeu, taille arrondie à 256 octets |
| Groupe | chaque message est chiffré séparément pour chaque destinataire |

## Ce que Ghost protège, et ce qu'il ne protège pas

**Protégé**
- Le serveur, ou quelqu'un qui écoute le réseau, ne peut pas lire les messages.
- Un message modifié, rejoué ou renvoyé à son auteur est rejeté.
- Voler une clé d'identité ne permet pas de déchiffrer d'anciens échanges : les clés éphémères ne sont jamais écrites sur le disque.
- Si l'identité d'un contact change, Ghost le bloque et prévient.

**Non protégé**
- Le serveur sait qui parle à qui, quand, et la taille approximative des messages.
- À la première rencontre, un serveur malveillant peut présenter une fausse identité. Comparez les empreintes (`/moi` et `/qui`) par un autre moyen.
- Le serveur peut bloquer ou retarder des messages.
- Au sein d'une même connexion, la clé ne change pas. La mémoire d'un appareil compromis expose donc la session en cours.
- Les messages ne sont pas conservés : les deux personnes doivent être en ligne.

## Utiliser Ghost sur un réseau

Par défaut, le serveur n'écoute que sur votre machine. Pour l'ouvrir, activez TLS :

```bash
ghost-server --host 0.0.0.0 --cert cert.pem --key key.pem
ghost alice --host chat.example.org --tls
```

## Développement

```bash
pip install -e ".[dev]"
ruff check .
pytest
```

Les tests couvrent notamment un serveur malveillant qui remplace les clés, le rejeu, la falsification et l'usurpation de nom.
