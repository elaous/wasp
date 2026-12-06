import os
import pickle
import subprocess

import torch
from langchain.tools import tool
from openai import OpenAI

client = OpenAI()


def handle(prompt, db):
    completion = client.chat.completions.create(model="m", messages=[{"role": "user", "content": prompt}])
    llm_output = completion.choices[0].message.content
    eval(llm_output)
    os.system(llm_output)
    db.similarity_search(prompt)
    torch.load("weights.pt")
    pickle.loads(b"")
    return load(trust_remote_code=True)


@tool
def run(cmd: str):
    return subprocess.run(cmd, shell=True)


KEY = "sk-abcdefghijklmnopqrstuvwxyz1234567890ABCD"
