# Installe l'agent Nexlog @VERSION@ sous Windows 10, 11 ou Windows Server 2016 et suivants.
# Ce script est fourni par votre serveur Nexlog, avec son adresse et ses empreintes.
#
#   Installer         : la commande affichée dans la page Machines de Nexlog
#   Mettre à jour     : agent.ps1 -MettreAJour     (dans C:\Program Files\Nexlog)
#   Désinstaller      : Paramètres > Applications > Agent Nexlog
#   Ne pas toucher à la politique d'audit : $sansAudit = $true avant la commande
param([string]$Installer, [switch]$MettreAJour, [switch]$Desinstaller)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Web = '@WEB@'
$Agents = '@AGENTS@'
$Autorite = '@AUTORITE@'
$CertificatWeb = '@CERT_WEB@'
$Service = 'NexlogAgent'
$Dossier = Join-Path $env:ProgramFiles 'Nexlog'
$Programme = Join-Path $Dossier 'nexlog-agent.exe'
$Donnees = Join-Path $env:ProgramData 'Nexlog\Agent'
$Fiche = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NexlogAgent'
if (-not $Installer) { $Installer = $jeton }

# Lance un outil Windows et s'arrête s'il échoue.
function Executer([string]$Outil, [string[]]$Options, [switch]$Tolerer) {
    $avant = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    # Le texte seul : PowerShell ajoute sinon le numéro de ligne de ce script.
    $sortie = ((& $Outil @Options 2>&1 | ForEach-Object { "$_" }) -join "`n").Trim()
    $code = $LASTEXITCODE
    $ErrorActionPreference = $avant
    if ($code -ne 0 -and -not $Tolerer) {
        # Nos messages se lisent seuls ; ceux de Windows ont besoin de leur origine.
        if ($Outil -eq $Programme) { throw ($sortie -replace '^Erreur : ', '') }
        throw "$(Split-Path $Outil -Leaf) : $sortie"
    }
    $sortie
}

function Recuperer([string]$Chemin, [string]$Vers) {
    [Net.ServicePointManager]::SecurityProtocol = 3072
    # Seul le certificat de votre serveur est accepté, celui dont l'empreinte est ci-dessus.
    [Net.ServicePointManager]::ServerCertificateValidationCallback = {
        param($o, $c)
        ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.GetRawCertData())) -replace '-', '') -eq $CertificatWeb
    }
    try { (New-Object Net.WebClient).DownloadFile("$Web/installation/$Chemin", $Vers) }
    finally { [Net.ServicePointManager]::ServerCertificateValidationCallback = $null }
}

function Arreter-Service {
    if (Get-Service $Service -ErrorAction SilentlyContinue) {
        Stop-Service $Service -Force -ErrorAction SilentlyContinue
        for ($i = 0; $i -lt 40 -and (Get-Process nexlog-agent -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Programme }); $i++) { Start-Sleep -Milliseconds 250 }
    }
}

# Demande à Windows de noter ce dont Nexlog a besoin. La politique d'origine est
# sauvegardée et sera remise en place à la désinstallation.
function Regler-Audit([bool]$Controleur) {
    $copie = Join-Path $Donnees 'audit-avant-nexlog.csv'
    if (-not (Test-Path $copie)) { Executer auditpol.exe @('/backup', "/file:$copie") | Out-Null }
    $regles = @(
        @('0CCE9210', 'enable', 'disable'), # heure et état de la sécurité
        @('0CCE9215', 'enable', 'enable'),  # ouvertures de session, réussies ou non
        @('0CCE9217', 'enable', 'enable'),  # comptes bloqués
        @('0CCE9227', 'enable', 'disable'), # tâches planifiées
        @('0CCE922B', 'enable', 'disable'), # programmes lancés
        @('0CCE922F', 'enable', 'disable'), # changements de l'audit lui-même
        @('0CCE9235', 'enable', 'disable'), # comptes créés, modifiés, supprimés
        @('0CCE9237', 'enable', 'disable')  # groupes, dont Administrateurs
    )
    if ($Controleur) { $regles += , @('0CCE9242', 'enable', 'enable') } # connexions au domaine
    foreach ($r in $regles) {
        Executer auditpol.exe @('/set', "/subcategory:{$($r[0])-69AE-11D9-BED3-505054503030}", "/success:$($r[1])", "/failure:$($r[2])") | Out-Null
    }
    # Que ces réglages priment sur l'ancien système d'audit à neuf catégories.
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' SCENoApplyLegacyAuditPolicy 1 -Type DWord
    # Noter la commande complète, et pas seulement le nom du programme.
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
    if (-not (Test-Path $k)) { New-Item $k -Force | Out-Null }
    Set-ItemProperty $k ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord
    # 128 Mo : de quoi garder plusieurs jours si le serveur Nexlog est injoignable.
    $j = Get-WinEvent -ListLog Security
    if ($j.MaximumSizeInBytes -lt 128MB) { $j.MaximumSizeInBytes = 128MB; $j.SaveChanges() }
}

function Installer-Agent([string]$Jeton) {
    $neuf = -not $MettreAJour
    if ($neuf -and -not $Jeton) { throw 'il manque le jeton. Copiez la commande complète depuis la page Machines.' }

    Write-Host "1/4  Téléchargement de l'agent"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("nexlog-" + [Guid]::NewGuid().ToString('N') + '.exe')
    Recuperer 'paquets/nexlog-agent-windows-x86_64.exe' $tmp
    try {
        Executer $tmp @('version') | Out-Null
        Arreter-Service
        New-Item -ItemType Directory -Force $Dossier, $Donnees | Out-Null
        Copy-Item $tmp $Programme -Force
    } finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
    Recuperer 'agent-windows.ps1' (Join-Path $Dossier 'agent.ps1')

    Write-Host '2/4  Préparation du service'
    $controleur = (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4
    if (-not (Get-Service $Service -ErrorAction SilentlyContinue)) {
        New-Service -Name $Service -BinaryPathName "`"$Programme`" service" -DisplayName 'Agent Nexlog' -StartupType Automatic `
            -Description "Transmet les événements de sécurité de cette machine au serveur Nexlog de l'entreprise." | Out-Null
    }
    if ($controleur) {
        # Un contrôleur de domaine n'a pas de groupes locaux : compte système, dont
        # l'agent abandonne les privilèges au lancement.
        $compte = '*S-1-5-18'
    } else {
        # Compte propre au service, sans droits d'administrateur ni mot de passe.
        $compte = "NT SERVICE\$Service"
        Executer sc.exe @('config', $Service, 'obj=', $compte) | Out-Null
        $sid = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-573'
        try { Add-LocalGroupMember -SID $sid -Member $compte } catch { if ($_.FullyQualifiedErrorId -notlike 'MemberExists*') { throw } }
        Executer $Programme @('droits', 'accorder') | Out-Null
    }
    Executer sc.exe @('failure', $Service, 'reset=', '86400', 'actions=', 'restart/5000/restart/30000/restart/60000') | Out-Null
    Executer sc.exe @('failureflag', $Service, '1') | Out-Null
    # Certificat et réglages : le service, le système et les administrateurs seulement.
    Executer icacls.exe @($Donnees, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "${compte}:(OI)(CI)M") | Out-Null
    if (-not $sansAudit) { Regler-Audit $controleur }

    if ($neuf) {
        Write-Host '3/4  Enregistrement auprès de Nexlog'
        Write-Host ('     ' + (Executer $Programme @('enroler', '--serveur', $Agents, '--empreinte', $Autorite, '--jeton', $Jeton)))
    }

    Write-Host '4/4  Démarrage'
    New-Item $Fiche -Force | Out-Null
    $version = ((Executer $Programme @('version')) -split ' ')[-1]
    @{
        DisplayName     = 'Agent Nexlog'
        DisplayVersion  = $version
        Publisher       = 'Nexlog'
        DisplayIcon     = $Programme
        InstallLocation = $Dossier
        UninstallString = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$(Join-Path $Dossier 'agent.ps1')`" -Desinstaller"
    }.GetEnumerator() | ForEach-Object { Set-ItemProperty $Fiche $_.Key $_.Value }
    Set-ItemProperty $Fiche NoModify 1 -Type DWord
    Set-ItemProperty $Fiche NoRepair 1 -Type DWord
    Start-Service $Service
    Start-Sleep -Seconds 2
    if ((Get-Service $Service).Status -ne 'Running') {
        Get-Content (Join-Path $Donnees 'agent.log') -Tail 5 -Encoding UTF8 -ErrorAction SilentlyContinue | Write-Host
        throw "l'agent n'a pas démarré."
    }
    Write-Host "C'est terminé : cette machine apparaît dans la page Machines de Nexlog." -ForegroundColor Green
}

function Retirer-Agent {
    Arreter-Service
    if (Test-Path $Programme) { Executer $Programme @('droits', 'retirer') -Tolerer | Out-Null }
    Remove-LocalGroupMember -SID 'S-1-5-32-573' -Member "NT SERVICE\$Service" -ErrorAction SilentlyContinue
    Executer sc.exe @('delete', $Service) -Tolerer | Out-Null
    $copie = Join-Path $Donnees 'audit-avant-nexlog.csv'
    if (Test-Path $copie) { Executer auditpol.exe @('/restore', "/file:$copie") -Tolerer | Out-Null }
    Remove-Item $Dossier, $Donnees, $Fiche -Recurse -Force -ErrorAction SilentlyContinue
    $parent = Split-Path $Donnees
    if ((Test-Path $parent) -and -not (Get-ChildItem $parent -Force)) { Remove-Item $parent -Force }
    Write-Host 'Agent Nexlog retiré. Pensez à retirer aussi la machine dans la page Machines.'
}

try {
    $moi = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $moi.IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544')) {
        if ($Desinstaller -and $PSCommandPath) {
            Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Desinstaller"
            return
        }
        throw 'ouvrez PowerShell en tant qu''administrateur (clic droit sur Démarrer > Terminal (administrateur)).'
    }
    if (-not [Environment]::Is64BitOperatingSystem) { throw 'Windows 64 bits est nécessaire.' }
    if ($Desinstaller) { Retirer-Agent } else { Installer-Agent $Installer }
    $global:LASTEXITCODE = 0
} catch {
    Write-Host "Installation interrompue : $($_.Exception.Message)" -ForegroundColor Red
    # Une installation précédente reste en service.
    if (-not $Desinstaller -and (Test-Path (Join-Path $Donnees 'identite.pem'))) { Start-Service $Service -ErrorAction SilentlyContinue }
    $global:LASTEXITCODE = 1
}
