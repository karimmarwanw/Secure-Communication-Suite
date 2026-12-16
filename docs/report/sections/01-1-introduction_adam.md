# Introduction

## Background and Problem Statement

Internet services send data across networks that their users do not control. A passive attacker on the way can read the traffic, and an active attacker can change it, replay old messages or pretend to be the server. Data stored on a computer is exposed as well: a stolen password file or private key can reveal as much as an intercepted message.

Cryptography offers the tools against these threats, but each one is only secure when it is used correctly, and mistakes often appear where the tools are combined: encryption without authentication, a nonce used twice, a key exchanged without checking who is on the other side, or a password sent before the connection is encrypted. The aim of this project is therefore to implement the main cryptographic techniques and to integrate them correctly into one working application that protects data both in transit and at rest.

## Scope

The Secure Communication Suite is a command-line chat application. A server accepts many clients over TCP; users register, log in with a password or with their RSA key, and send messages to one user or to everyone online. It contains the six modules of the project description: a block cipher module, a public-key module, a hashing module, a key management module, an authentication module and an internet services security module. It is written in Python 3.11 with the pycryptodome library. A graphical interface, end-to-end encryption between users and certificates from a real certificate authority are outside the scope of the project.
