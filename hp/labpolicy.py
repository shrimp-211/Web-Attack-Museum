"""Identifiers shared by the historical lab inventory and runtime deny rules."""
NETWORK = 'hp-labs'
LABS = {
    'lab-dvwa': (18080, 80, 'vulnerables/web-dvwa'),
    'lab-bwapp': (18081, 80, 'raesene/bwapp'),
    'lab-sqli': (18082, 80, 'acgpiano/sqli-labs'),
    'lab-xss': (18083, 80, 'hominsu/xss-labs'),
    'lab-upload': (18084, 80, 'c0ny1/upload-labs'),
    'lab-juice': (18085, 3000, 'bkimminich/juice-shop'),
    'lab-webgoat': (18086, 8080, 'webgoat/webgoat'),
    'lab-struts2': (18087, 8080, 'vulhub/struts2'),
    'lab-wrongsecrets': (18088, 8080, 'jeroenwillemsen/wrongsecrets'),
}
PORTS = {str(p): name for name, (p, _, _) in LABS.items()}


def lab_image(ref: str) -> bool:
    # Strip a digest and tag without mistaking a registry port for a tag.
    image = ref.strip().lower().split('@', 1)[0]
    directory, _, name = image.rpartition('/')
    repo = f'{directory}/{name.split(":", 1)[0]}'
    return any(repo == r or repo.endswith('/' + r) for _, _, r in LABS.values())


def restricted(name: str, definition: dict) -> bool:
    key = name.strip().lower().removeprefix('hp-dyn-').removeprefix('hp-')
    if (key.startswith('lab-') or str(definition.get('network', '')).strip().lower() == NETWORK
            or lab_image(str(definition.get('image', '')))):
        return True
    ports = definition.get('ports', [])
    if not isinstance(ports, list):
        return True
    try:
        return any(str(int(p)) in PORTS for p in ports)
    except (ValueError, TypeError, OverflowError):
        return True
