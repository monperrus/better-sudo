"""Asks the model for the advice on the trusted screen: a Chat/completions payload on stdin, the reply on stdout.

It runs as a throwaway user on root's copy of two modules of the smorgasbot package, next to this file. `_inference_db`
is ours: it fixes the server.
"""

from smorgasbot.inference.commands.anthropic_completions import main

main()
