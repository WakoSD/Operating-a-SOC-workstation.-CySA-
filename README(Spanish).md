# Operar una estación de trabajo de SOC (CySA+)

**Contexto:** Lab de orientación de CompTIA CySA+ en simulador (Cert Master).
Asumes el rol de analista en una empresa pequeña sin SOC dedicado, con una
estación que reúne las herramientas básicas de monitoreo y gestión de incidentes.

**Dominio:** Security Operations (monitoreo, triaje y análisis de alertas)

## Qué practiqué
- Navegar el entorno del simulador y alternar entre las VMs.
- Triaje de alertas en un gestor de incidentes (DFIR-IRIS): revisar alertas
  de severidad alta, fusionarlas en un caso y analizar su contenido.
- Investigar la misma alerta en el SIEM (Wazuh) con Threat Hunting,
  filtrando por nivel de severidad y revisando los detalles del evento.
- Cerrar el caso clasificándolo correctamente.
- Reconocer la topología de red: DNS, router interno (VyOS) y firewall (OPNsense).

## Investigación de la alerta
1. En el gestor de incidentes aparecían alertas de nivel 15 por un ejecutable
   creado en una carpeta usada comúnmente por malware, asociada a la técnica
   MITRE T1105 (Ingress Tool Transfer).
2. En el SIEM filtré eventos de nivel alto y revisé los campos del evento:
   - `rule.description` y `rule.groups`: confirman que la detección viene de Sysmon
     y la correlación con tácticas y técnicas de MITRE ATT&CK.
   - `data.win.eventdata.targetFilename`: el archivo era un script temporal de
     PowerShell (`PSScriptPolicyTest*.ps1`).
3. **Conclusión:** falso positivo. PowerShell crea ese archivo temporal al
   verificar su política de ejecución, por lo que no indica actividad maliciosa.
   La regla se disparó por la ubicación (carpeta Temp), no por el comportamiento.

## Cierre del caso
Clasifiqué la alerta como falso positivo con severidad informativa,
actualizando el estado del caso en el gestor de incidentes.

## Reconocimiento de la red
- Es una red de dominio Windows. El controlador de dominio gestiona la autenticación
  y también ofrece DNS, DHCP y certificados.
- Las subredes se separan por riesgo: servidores y equipo de administración
  (más críticos), clientes (menor riesgo), una zona de borde y una zona
  apantallada (screened) donde vive el servidor web.
- El equipo de administración, aunque es cliente, se trata como activo de alto
  riesgo porque gestiona otros sistemas.
- El firewall reenvía hacia el exterior solo tráfico web, SSH y correo.

## Lecciones aprendidas
- Un nivel de severidad alto no equivale a incidente real: hay que validar el contexto
  (proceso, usuario, archivo y ruta) antes de escalar.
- Documentar la razón del falso positivo permite afinar reglas y reducir ruido.
- Conocer la topología ayuda a priorizar: no es lo mismo una alerta en un
  servidor crítico que en un cliente.

## Cómo lo aplicaría en un SOC real
Ante una alerta similar, validaría el proceso padre, el usuario y la ruta,
buscaría el patrón en otros hosts y, si es benigno, propondría una excepción
documentada en la regla en vez de simplemente cerrarla.

> Documentación personal de estudio. No incluye contenido del proveedor.
