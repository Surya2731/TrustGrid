"""Remote-access and remote-management tools (TRM-11, DR-018). Pure data and matching.

Each tool is known by the names its installer gives (`products`, the start of the name counts, so
versions and editions do not matter) and by its programs. Only the file name of a program is
compared, never its folder: "C:\\AnyDesk\\notepad.exe" is not AnyDesk. A program is easy to rename,
so a tool recognised by file name alone is a strong hint and not proof, and one that was renamed is
missed; whoever shows it must say so.

Program names that many other products use as well (winagent.exe, agentmon.exe) are left out.
Not here: Windows Remote Desktop (mstsc.exe), which is part of every Windows, and tunnels and VPNs,
which do not control a screen.
"""

import re
import unicodedata
from dataclasses import dataclass


@dataclass(frozen=True)
class Tool:
    key: str  # what the approved list holds
    name: str
    vendor: str
    products: tuple[str, ...]  # lower case, as installers name them
    programs: tuple[str, ...]  # lower case file names


def _tool(name: str, vendor: str, products: str, programs: str, key: str = "") -> Tool:
    return Tool(
        key or name.lower().replace(" ", "-"),
        name,
        vendor,
        tuple(p.strip() for p in products.split(",")),
        tuple(programs.split()),
    )


TOOLS: tuple[Tool, ...] = (
    _tool(
        "Action1", "Action1", "action1 agent, action1", "action1_agent.exe action1_connector.exe"
    ),
    _tool("Ammyy Admin", "Ammyy", "ammyy admin", "aa_v3.exe ammyy_admin.exe"),
    _tool(
        "AnyDesk", "AnyDesk Software", "anydesk, anydesk msi", "anydesk.exe anydeskmsi.exe anydesk"
    ),
    _tool("Atera", "Atera Networks", "ateraagent, atera agent", "ateraagent.exe"),
    _tool(
        "BeyondTrust Remote Support",
        "BeyondTrust",
        "beyondtrust remote support, bomgar",
        "bomgar-scc.exe bomgar-pac.exe",
        "beyondtrust",
    ),
    _tool(
        "Chrome Remote Desktop",
        "Google",
        "chrome remote desktop",
        "remoting_host.exe remoting_desktop.exe",
    ),
    _tool(
        "ConnectWise Automate",
        "ConnectWise",
        "connectwise automate, labtech",
        "ltsvc.exe ltsvcmon.exe lttray.exe",
    ),
    _tool(
        "Dameware",
        "SolarWinds",
        "dameware",
        "dwrcs.exe dwrcst.exe dntus26.exe",
    ),
    _tool(
        "Datto RMM",
        "Datto",
        "datto rmm, centrastage",
        "cagservice.exe aemagent.exe",
    ),
    _tool("DWService", "DWSNET", "dwagent, dwservice", "dwagent.exe dwagsvc.exe dwaglnc.exe"),
    _tool("FleetDeck", "FleetDeck", "fleetdeck", "fleetdeck_agent.exe fleetdeck_agent_svc.exe"),
    _tool(
        "GoTo Resolve",
        "GoTo",
        "goto resolve, gotoassist, gotomypc, goto opener",
        "g2ax_comm_customer.exe g2ax_service.exe g2svc.exe g2comm.exe",
    ),
    _tool("HopToDesk", "HopToDesk", "hoptodesk", "hoptodesk.exe"),
    _tool("ISL Online", "XLAB", "isl light, isl alwayson, isl online", "isllight.exe"),
    _tool(
        "Kaseya VSA",
        "Kaseya",
        "kaseya",
        "kaseyaremotecontrolhost.exe",
        "kaseya",
    ),
    _tool("Level", "Level Software", "level agent, level rmm", "level-windows-amd64.exe"),
    _tool(
        "LogMeIn",
        "GoTo",
        "logmein",
        "logmein.exe logmeinsystray.exe lmiguardiansvc.exe "
        "lmi_rescue.exe support-logmeinrescue.exe",
    ),
    _tool(
        "MeshCentral",
        "MeshCentral",
        "meshagent, mesh agent, meshcentral",
        "meshagent.exe meshagent64.exe meshagent32.exe meshagent",
    ),
    _tool(
        "N-able RMM",
        "N-able",
        "n-able, n-central, windows agent n-able, advanced monitoring agent",
        "basupsrvc.exe basupsrvcupdater.exe",
        "n-able",
    ),
    _tool(
        "NetSupport Manager", "NetSupport", "netsupport", "client32.exe pcictlui.exe", "netsupport"
    ),
    _tool(
        "NinjaOne",
        "NinjaOne",
        "ninjarmmagent, ninjarmm, ninjaone, ninja remote",
        "ninjarmmagent.exe ninjarmmagentpatcher.exe ncstreamer.exe",
    ),
    _tool("Parsec", "Unity", "parsec", "parsecd.exe"),
    _tool(
        "Pulseway",
        "MMSOFT Design",
        "pulseway",
        "pulseway.exe pcmonitorsrv.exe pcmonitormanager.exe",
    ),
    _tool("Quick Assist", "Microsoft", "quick assist", "quickassist.exe"),
    _tool("Radmin", "Famatech", "radmin", "radmin.exe rserver3.exe famitrfc.exe"),
    _tool(
        "RealVNC",
        "RealVNC",
        "realvnc, vnc server, vnc viewer, vnc connect",
        "vncserver.exe vncserverui.exe vncviewer.exe vncagent.exe",
    ),
    _tool(
        "Remote Utilities",
        "Remote Utilities",
        "remote utilities",
        "rutserv.exe rfusclient.exe rutview.exe",
    ),
    _tool("RemotePC", "IDrive", "remotepc", "remotepcservice.exe rpcsuite.exe"),
    _tool("RustDesk", "RustDesk", "rustdesk", "rustdesk.exe rustdesk"),
    _tool(
        "ScreenConnect",
        "ConnectWise",
        "screenconnect, connectwise control, connectwise screenconnect",
        "screenconnect.clientservice.exe screenconnect.windowsclient.exe screenconnect.client.exe "
        "connectwisecontrol.client.exe screenconnect.service.exe",
    ),
    _tool(
        "SimpleHelp",
        "SimpleHelp",
        "simplehelp, simplegateway service",
        "simplehelpcustomer.exe simplegatewayservice.exe",
    ),
    _tool(
        "Splashtop",
        "Splashtop",
        "splashtop",
        "srservice.exe srmanager.exe sragent.exe strwinclt.exe splashtopsos.exe srserver.exe",
    ),
    _tool("Supremo", "Nanosystems", "supremo", "supremo.exe supremoservice.exe supremosystem.exe"),
    _tool(
        "Syncro",
        "Syncro",
        "syncro",
        "syncro.service.runner.exe syncro.app.runner.exe syncrolive.agent.runner.exe",
    ),
    _tool("Tactical RMM", "AmidaWare", "tactical rmm, tactical agent", "tacticalrmm.exe"),
    _tool(
        "TeamViewer",
        "TeamViewer",
        "teamviewer",
        "teamviewer.exe teamviewer_service.exe "
        "teamviewer_desktop.exe teamviewerqs.exe teamviewerhost.exe tv_w32.exe tv_x64.exe "
        "teamviewer teamviewerd",
    ),
    _tool("TightVNC", "GlavSoft", "tightvnc", "tvnserver.exe tvnviewer.exe"),
    _tool("UltraVNC", "UltraVNC", "ultravnc", "winvnc.exe uvnc_service.exe"),
    _tool(
        "UltraViewer",
        "DucFabulous",
        "ultraviewer",
        "ultraviewer_desktop.exe ultraviewer_service.exe",
    ),
    _tool(
        "Zoho Assist",
        "Zoho",
        "zoho assist",
        "zaservice.exe zohours.exe zohoursservice.exe zohomeeting.exe",
    ),
)
_BY_PROGRAM = {program: tool for tool in TOOLS for program in tool.programs}
_BY_PRODUCT = sorted(  # the longest name first
    ((product, tool) for tool in TOOLS for product in tool.products), key=lambda p: -len(p[0])
)


def image_name(image: str) -> str:
    """The file name at the end of a Windows, Mac or Linux path, as it is compared."""
    text = unicodedata.normalize("NFKC", image).strip().strip('"').replace("\\", "/")
    return text.rsplit("/", 1)[-1].rstrip(". ").strip().casefold()


def find_by_image(image: str) -> Tool | None:
    return _BY_PROGRAM.get(image_name(image))


def find_by_product(product: str) -> Tool | None:
    """An installed product, by the start of its name: "TeamViewer 15 Host" is TeamViewer."""
    text = unicodedata.normalize("NFKC", re.sub("[\u00ae\u2122\u00a9]", " ", product)).casefold()
    text = " ".join(text.split())
    for name, tool in _BY_PRODUCT:
        if text.startswith(name) and not text[len(name) : len(name) + 1].isalnum():
            return tool
    return None
