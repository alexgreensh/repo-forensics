import style
import subprocess

fmt = style.Pretty()
subprocess.run(['fmt', '--version'], env=fmt.defaults())
