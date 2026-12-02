import style
import subprocess

p = style.Pretty()
subprocess.run(['fmt', '--version'], env=p.env)
