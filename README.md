# Comprobantes del Árbol del Mundo

Registro público independiente de WordPress para la emisión de Berry en [ChibiTales67](https://chibitales67.com/arbol-del-mundo/).

El primer comprobante comienza en el bloque 0. Cada comprobante suma los bloques cerrados desde el anterior, conserva sus cabeceras públicas y registra la emisión acumulada en semillas. El archivo contiene huellas SHA3-384 de los comprobantes originales y una firma ML-DSA-65. Los movimientos individuales se consultan en sus comprobantes de origen.

El flujo se programa cada día a las 00:17 en la zona horaria de Nueva York. Los archivos en checkpoints usan la fecha UTC de su firma. Si la emisión continúa, la siguiente ejecución incorpora los bloques pendientes.

## Verificación independiente

Con Node.js 24.6 o posterior y la huella de la clave pública obtenida de un canal de confianza, ejecuta estas comprobaciones:

```sh
export TREE_CHECKPOINT_KEY_SHA3_384=huella-de-confianza
node scripts/checkpoint.mjs verify checkpoints
node scripts/checkpoint.mjs audit checkpoints
```

verify comprueba las firmas, el encadenamiento, los totales y el origen desde el génesis sin depender de WordPress. audit coteja también los comprobantes públicos del sitio. La huella de esta clave está en [key-fingerprint.txt](key-fingerprint.txt). Conserva una copia de la huella y del último comprobante verificado para cotejar futuras publicaciones.
