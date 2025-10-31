# Raw Socket Network Scanner (Rust)

Projet de scanner réseau utilisant des raw sockets en Rust. Le programme construit manuellement les headers Ethernet (L2), IPv4 (L3) et TCP/UDP (L4).

## Auteur

Keywi

## Build Instructions

Pour compiler le projet :

```bash
cargo build --release
```

Le projet nécessite Rust 1.75.0 (spécifié dans `rust-toolchain.toml`). Si vous n'avez pas cette version, elle sera téléchargée automatiquement.

## Utilisation

Le programme accepte plusieurs options en ligne de commande. Chaque option peut être utilisée indépendamment ou combinée avec d'autres.

### Options disponibles

- `--src_ip=<IPv4>` : Adresse IP source pour le header IP
- `--dst_ip=<IPv4>` : Adresse IP destination pour le header IP
- `--dest_port=<port>` : Port de destination (layer 4)
- `--src_mac=<aa:bb:cc:dd:ee:ff>` : Adresse MAC source pour le header Ethernet
- `--dst_mac=<aa:bb:cc:dd:ee:ff>` : Adresse MAC destination pour le header Ethernet
- `--l4_protocol=<udp|tcp>` : Choix du protocole layer 4 (TCP ou UDP)
- `--timeout_ms=<milliseconds>` : Délai en millisecondes (utilisé pour la temporisation)
- `--debug_file=<path>` : Fichier pour sauvegarder le debug output
- `--debug_format=<json|pcap>` : Format du fichier de debug (json ou pcap)
- `--ip_bitfield=<hex>` : Valeur 8-bit en hexadécimal à appliquer dans le champ flags de l'IP header (ex: 0x04)
- `--dry_run` : Mode test - ne pas envoyer les paquets sur le réseau

### Exemples d'utilisation

```bash
# Tester avec une IP source specifique
cargo run -- --src_ip=192.168.25.2

# Tester avec une IP destination
cargo run -- --dst_ip=192.168.1.25

# Specifier un port de destination
cargo run -- --dest_port=8080

# Definir les adresses MAC
cargo run -- --src_mac=aa:bb:cc:dd:ee:ff
cargo run -- --dst_mac=11:22:33:44:55:66

# Choisir le protocole L4
cargo run -- --l4_protocol=udp
cargo run -- --l4_protocol=tcp

# Ajouter un timeout
cargo run -- --timeout_ms=2000

# Generer un fichier pcap
cargo run -- --debug_file=./debug.pcap --debug_format=pcap

# Generer un fichier JSON
cargo run -- --debug_file=./debug.json --debug_format=json

# Test avec ip_bitfield et mode dry_run
cargo run -- --ip_bitfield=0x04 --dry_run

# Exemple combiner
cargo run -- --src_ip=10.0.0.5 --dst_ip=10.0.0.1 --dest_port=443 \
  --l4_protocol=tcp --debug_file=scan.pcap --debug_format=pcap --dry_run
```

## Format des fichiers de sortie

### Format PCAP

Quand `--debug_format=pcap` est utilisé, le programme génère un fichier pcap lisible par Wireshark ou tshark. Le fichier contient le paquet complet avec tous les headers (Ethernet, IP, TCP/UDP).

Pour lire le fichier avec tshark :
```bash
tshark -r debug.pcap -V
```

### Format JSON

Quand `--debug_format=json` est utilisé, le programme génère un fichier JSON contenant tous les champs des headers décodés :

```json
{
  "ethernet": {
    "src_mac": "00:11:22:33:44:55",
    "dst_mac": "ff:ff:ff:ff:ff:ff",
    "ether_type": "0x0800"
  },
  "ipv4": {
    "version": 4,
    "ihl": 5,
    "tos": 0,
    "total_length": 40,
    "identification": 4660,
    "flags": 0,
    "fragment_offset": 0,
    "ttl": 64,
    "protocol": "TCP",
    "checksum": "0x1234",
    "src_ip": "192.168.1.100",
    "dst_ip": "192.168.1.1"
  },
  "layer4": {
    "src_port": 54321,
    "dst_port": 80,
    "seq_num": 305419896,
    "ack_num": 0,
    "data_offset": 5,
    "flags": "0x002",
    "window_size": 8192,
    "checksum": "0xabcd",
    "urgent_pointer": 0
  }
}
```

## Checksums

Le programme calcule correctement les checksums pour :
- **IP checksum** : Calculé sur le header IP complet
- **TCP checksum** : Calculé avec le pseudo-header (IP source, IP dest, protocole) + header TCP
- **UDP checksum** : Calculé avec le pseudo-header + header UDP

Les checksums sont calculés même en mode `--dry_run` et sont visibles dans les fichiers de debug.

## Privilèges requis

Le programme peut fonctionner **sans privilèges root** en utilisant l'option `--dry_run`. Dans ce mode, les paquets sont uniquement construits et sauvegardés dans les fichiers de debug, sans être envoyés sur le réseau.

Pour l'envoi réel de paquets (non implémenté dans cette version pour des raisons de sécurité), des privilèges root seraient nécessaires pour créer des raw sockets.

## Structure du code

- `src/main.rs` : Fichier principal contenant tout le code
  - Parsing des arguments CLI avec `clap`
  - Structures pour les headers Ethernet, IP, TCP et UDP
  - Fonctions de calcul des checksums
  - Génération des fichiers pcap et JSON

## Dépendances

Le projet n'utilise **aucune dépendance externe** pour faciliter le build et la reproductibilité.

Tout est implémenté manuellement :
- Parsing des arguments CLI : implémentation custom
- Génération JSON : implémentation custom
- Écriture des fichiers pcap : implémentation manuelle du format pcap
- Calcul des checksums : implémentation des RFCs (791 pour IP, 793 pour TCP, 768 pour UDP)

## Tests

Pour tester les différentes options individuellement :

```bash
# Test basique
cargo run -- --src_ip=10.0.0.1 --debug_file=test.pcap --debug_format=pcap --dry_run

# Vérifier le fichier généré
tshark -r test.pcap

# Test avec JSON
cargo run -- --dst_ip=192.168.1.1 --dest_port=8080 --l4_protocol=udp \
  --debug_file=test.json --debug_format=json --dry_run

cat test.json
```