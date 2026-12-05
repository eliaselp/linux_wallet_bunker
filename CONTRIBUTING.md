# Contribuir a Linux Wallet Bunker

Gracias por el interés. Este es un proyecto personal con un requisito claro:
**el repositorio canónico debe permanecer bajo la autoría de su autor original**.
La licencia permite usar, estudiar, modificar y redistribuir el software, pero
no transfiere la autoría de la obra original.

## Reglas

1. **Issues y sugerencias**: son bienvenidos. Al enviarlos no se transfiere
   ningún derecho sobre el código del proyecto.
2. **Pull requests**: no se fusionarán sin un **CLA (Contributor License
   Agreement)** firmado que ceda los derechos patrimoniales de la contribución
   al autor del proyecto. El texto base está en [CLA.md](CLA.md).
3. **Sin CLA**: puedes hacer un fork y modificar el código bajo los términos de
   la AGPL-3.0-only, pero ese fork es una obra derivada independiente; sus
   cambios son tuyos y no convierten al fork en el repositorio oficial ni en
   coautor de la obra original.
4. **Avisos**: cualquier redistribución debe conservar `LICENSE`, `NOTICE` y los
   avisos de copyright, y cumplir la AGPL-3.0-only.

## Antes de abrir un PR

- Abre un issue describiendo el cambio.
- No incluyas secretos, semillas, direcciones con fondos, logs de wallets ni
  datos personales.
- Ejecuta `python3 -m py_compile bunker.py` y
  `python3 -m unittest discover -s tests -v`.
- Para cambios de seguridad, sigue [docs/SECURITY.md](docs/SECURITY.md) y no
  publiques detalles explotables antes de coordinar una corrección.

## Autor

Elías Eduardo Liranza Pérez (GitHub: [eliaselp](https://github.com/eliaselp)).
