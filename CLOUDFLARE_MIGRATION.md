# Migrar el panel de Galaxy Network a Cloudflare (Gratis)

Esta guía te permite mover el panel desde Railway al **plan gratuito de Cloudflare** manteniendo el mismo MySQL de NexoHost, tus usuarios de staff, los rangos de Encargados y la Auditoría.

## 1. Crear el enlace Hyperdrive hacia tu MySQL
1. Entra al panel de **Cloudflare** → **Workers & Pages** → **Hyperdrive**.
2. Pulsa **Create configuration** (elige **MySQL**).
3. Pon los datos de tu base de datos de NexoHost (`host`, `port: 3306`, `database`, `user`, `password`).
4. **Muy importante:** desactiva el caché de consultas (**Query caching → Disabled**) para que los baneos, desbloqueos y el registro de auditoría aparezcan al instante.
5. Copia el **ID** del Hyperdrive creado.

## 2. Pegar el ID en `wrangler.toml`
Abre `wrangler.toml`, descomenta el bloque `[[hyperdrive]]` y pega tu ID:

```toml
[[hyperdrive]]
binding = "HYPERDRIVE"
id = "TU_HYPERDRIVE_ID_REAL"
```

Guarda y sube los cambios a tu repositorio de GitHub.

## 3. Desplegar el Worker desde GitHub
1. En **Cloudflare** → **Workers & Pages** → **Create** → **Import a repository**.
2. Selecciona tu repositorio de Galaxy Network.
3. En la configuración de compilación usa:
   - **Build command:** `npm run build`
   - **Deploy command:** `npx wrangler deploy`
4. Despliega el Worker.

## 4. Configurar los 3 secretos (sin subirlos a GitHub)
En tu Worker → **Settings** → **Variables and Secrets**, añade como **Secret** (cifrados):
- `ADMIN_USERNAME` → tu usuario de dueño.
- `ADMIN_PASSWORD` → tu contraseña de dueño.
- `SESSION_SECRET` → cualquier texto aleatorio largo (mínimo 32 caracteres).

## 5. Conectar `administracion.galaxygx.xyz`
1. En tu Worker → **Settings** → **Domains & Routes** → **Add** → **Custom Domain**.
2. Escribe `administracion.galaxygx.xyz`.
3. Si antes existía un registro `CNAME` apuntando a Railway, elimínalo en **DNS** para que Cloudflare cree el suyo automáticamente.

## 6. Comprobar y apagar Railway
1. Abre `https://administracion.galaxygx.xyz` e inicia sesión con tu cuenta de dueño.
2. Verifica **Sanciones**, **Auditoría** y **Equipo** (todas las cuentas y registros siguen intactos en MySQL).
3. Cuando confirmes que todo funciona, puedes pausar o eliminar el proyecto de Railway para dejar de pagar.
