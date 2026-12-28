"""Rebuild the five Android userspace components from project source."""
from pathlib import Path
import re
import subprocess
from host_support import java_tool

def run(*args,**kwargs):
    subprocess.run(tuple(map(str,args)),check=True,**kwargs)

def build(root,work,cc,sdk,java_home):
    if not sdk:
        raise ValueError("Android SDK API 35 and build-tools 35.0.0 were not detected")
    sdk=sdk.resolve()
    android=sdk/"platforms/android-35/android.jar"
    d8=sdk/"build-tools/35.0.0/lib/d8.jar"
    if not android.is_file() or not d8.is_file():
        raise ValueError("Android SDK needs platforms;android-35 and build-tools;35.0.0")
    java,javac=(java_tool(java_home,tool) for tool in ("java","javac"))
    version=subprocess.check_output([str(javac),"-version"],text=True,stderr=subprocess.STDOUT)
    if not re.search(r"\bjavac 17(?:[.\s]|$)",version):
        raise ValueError("JDK 17 required to reproduce the floating UI bytecode")
    overlay=root/"src/ui/java/org/madeinheaven/overlay"
    assets=work/"userspace"
    for child in ("native","ui","classes","dex"):
        (assets/child).mkdir(parents=True,exist_ok=True)
    classes=assets/"classes"
    dex=assets/"dex"
    run(javac,"-encoding","UTF-8","-source","8","-target","8","-nowarn","-classpath",
        android,"-d",classes,overlay/"Controls.java",overlay/"LucideIcons.java")
    run(java,"-cp",d8,"com.android.tools.r8.D8","--min-api","26","--lib",android,
        "--output",dex,*sorted((classes/"org/madeinheaven/overlay").glob("*.class")))
    (dex/"classes.dex").replace(assets/"ui/madeinheaven-ui-106.dex")

    flags=("-std=c11","-O2","-Wall","-Wextra","-Werror")
    ui=root/"src/ui"
    audio=root/"src/audio"
    load=root/"src/loader"
    run(*cc,*flags,"-fPIC","-shared",ui/"ui_agent.c","-o",assets/"ui/libmadeinheaven_ui-106.so","-ldl","-llog")
    run(*cc,*flags,"-I",ui,"-I",audio,load/"ui_loader.c","-o",assets/"ui/madeinheaven-ui-loader","-ldl")
    run(*cc,*flags,"-I",audio,load/"audio_loader.c","-o",assets/"native/madeinheaven-audio-loader","-ldl")
    run(*cc,*flags,"-DSONIC_INTERNAL","-fPIC","-c","-I",root,audio/"audio_service.c","-o",assets/"audio_service.o")
    run(*cc,"-std=c11","-O2","-Wall","-Wextra","-Wno-unused-parameter","-DSONIC_INTERNAL","-fPIC","-c",
        root/"third_party/sonic/sonic.c","-o",assets/"sonic.o")
    run(*cc,"-shared",assets/"audio_service.o",assets/"sonic.o","-o",assets/"native/libmadeinheaven_audio-68.so","-ldl","-llog","-lm")
    return assets
