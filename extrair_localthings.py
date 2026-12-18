#!/usr/bin/env python3
"""Leitura local de uma OwnerPSK do SmartThings em backup do proprio iPhone.

Utilitario independente, nao oficial. Revise antes de executar.
Requer Python 3.9+, cbor2 e, para backups criptografados, iphone_backup_decrypt.
Nao autentica no eletrodomestico: a validade deve ser verificada no LocalThings.
Nao usa rede nem grava chaves em arquivos. A dependencia de descriptografia
cria um indice temporario em claro; sua remocao nao equivale a apagamento seguro.

Base documental:
https://github.com/mbillow/localthings/blob/main/docs/credential-acquisition.md
https://github.com/jsharkey13/iphone_backup_decrypt
"""
from __future__ import annotations

import argparse
import base64
import binascii
import getpass
import io
import os
import plistlib
import re
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path
from typing import Any
from uuid import UUID

DOMAIN = "AppDomain-com.samsung.oneconnect4ios"
RELATIVE_PATH = "Library/Security/oic_svr_db_client.dat"
QUERY = "SELECT fileID, flags FROM Files WHERE domain = ? AND relativePath = ?"
MAX_STORE_BYTES = 64 * 1024 * 1024


class StopExtraction(Exception):
    """Erro cuja mensagem pode ser mostrada sem revelar credenciais."""


def field(obj: Any, name: str) -> Any:
    if not isinstance(obj, dict):
        raise StopExtraction("Estrutura CBOR nao reconhecida; leitura interrompida.")
    text_key, bytes_key = name, name.encode("ascii")
    if text_key in obj and bytes_key in obj:
        raise StopExtraction("Campos ambiguos no CBOR; leitura interrompida.")
    if text_key in obj:
        return obj[text_key]
    if bytes_key in obj:
        return obj[bytes_key]
    raise StopExtraction("Campo esperado ausente: " + name)


def canonical_uuid(value: Any) -> str:
    try:
        if isinstance(value, UUID):
            return str(value)
        if isinstance(value, bytes):
            if len(value) == 16:
                return str(UUID(bytes=value))
            value = value.decode("ascii")
        if not isinstance(value, str):
            raise ValueError
        return str(UUID(value.strip()))
    except (ValueError, UnicodeError, TypeError, AttributeError):
        raise StopExtraction("UUID ausente ou em formato nao reconhecido.") from None


def load_plist(path: Path) -> dict:
    try:
        with path.open("rb") as stream:
            result = plistlib.load(stream)
    except FileNotFoundError:
        raise StopExtraction("Arquivo necessario ausente: " + path.name) from None
    except plistlib.InvalidFileException:
        raise StopExtraction("Arquivo plist invalido: " + path.name) from None
    if not isinstance(result, dict):
        raise StopExtraction("Estrutura plist invalida: " + path.name)
    return result


def inspect_backup(path: Path) -> bool:
    status = load_plist(path / "Status.plist")
    if status.get("SnapshotState") != "finished":
        raise StopExtraction("Backup nao marcado como concluido. Finalize-o no Finder antes de ler.")
    manifest = load_plist(path / "Manifest.plist")
    encrypted = manifest.get("IsEncrypted")
    if not isinstance(encrypted, bool):
        raise StopExtraction("Nao foi possivel determinar se o backup e criptografado.")
    if not (path / "Manifest.db").is_file():
        raise StopExtraction("Manifest.db ausente. Confira a pasta do backup selecionada.")
    print("Backup concluido: sim")
    print("Backup criptografado: " + ("sim" if encrypted else "nao"))
    return encrypted


def one_file(cursor: sqlite3.Cursor) -> str:
    cursor.execute(QUERY, (DOMAIN, RELATIVE_PATH))
    rows = cursor.fetchmany(2)
    if not rows:
        raise StopExtraction("Arquivo do SmartThings nao encontrado neste backup.")
    if len(rows) != 1:
        raise StopExtraction("Mais de um arquivo correspondente; selecao ambigua, leitura interrompida.")
    file_id, flags = rows[0]
    if flags != 1 or not isinstance(file_id, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", file_id):
        raise StopExtraction("Entrada do Manifest.db em formato inesperado.")
    print("Arquivo do SmartThings: encontrado, correspondencia unica")
    return file_id


def read_store(path: Path, encrypted: bool) -> bytes:
    if not encrypted:
        uri = (path / "Manifest.db").as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True)) as connection:
            file_id = one_file(connection.cursor())
        physical_path = path / file_id[:2] / file_id
        if not physical_path.is_file():
            raise StopExtraction("Arquivo indexado ausente no backup.")
        if physical_path.stat().st_size > MAX_STORE_BYTES:
            raise StopExtraction("Arquivo maior que o limite de leitura deste utilitario.")
        return physical_path.read_bytes()

    try:
        from iphone_backup_decrypt import EncryptedBackup
        from iphone_backup_decrypt.exceptions import IncorrectPassphraseError
    except ImportError:
        raise StopExtraction("Instale iphone_backup_decrypt no ambiente Python utilizado.") from None
    if not sys.stdin.isatty():
        raise StopExtraction("Execute em um Terminal interativo para digitar a senha com seguranca.")
    password = getpass.getpass("Senha do BACKUP do iPhone (nao sera exibida): ")
    if not password:
        raise StopExtraction("Senha vazia; operacao cancelada.")
    print("Lendo o indice criptografado; nao inicie outro backup durante a leitura.")
    # A biblioteca cria seu Manifest.db temporario dentro deste diretorio privado.
    # A limpeza e tentativa de remocao normal, nao apagamento seguro de disco.
    with tempfile.TemporaryDirectory(prefix="localthings-") as scratch:
        old_tempdir = tempfile.tempdir
        decrypted = None
        try:
            tempfile.tempdir = scratch
            decrypted = EncryptedBackup(backup_directory=str(path), passphrase=password)
            password = None
            with decrypted.manifest_db_cursor() as cursor:
                one_file(cursor)
            data = decrypted.extract_file_as_bytes(RELATIVE_PATH, domain_like=DOMAIN)
            if len(data) > MAX_STORE_BYTES:
                raise StopExtraction("Arquivo maior que o limite de leitura deste utilitario.")
            return data
        except IncorrectPassphraseError:
            raise StopExtraction("A biblioteca nao conseguiu abrir o backup com essa senha.") from None
        finally:
            password = None
            # O destrutor da biblioteca fecha o indice e remove seus temporarios.
            # O contexto externo remove tambem a pasta privada em saidas normais.
            if decrypted is not None:
                del decrypted
            tempfile.tempdir = old_tempdir


def decode_cbor(data: bytes) -> Any:
    try:
        import cbor2
    except ImportError:
        raise StopExtraction("Instale cbor2 no ambiente Python utilizado.") from None
    try:
        source = io.BytesIO(data)
        value = cbor2.CBORDecoder(source).decode()
        if source.read(1):
            raise StopExtraction("CBOR com dados adicionais; formato nao suportado por este utilitario.")
        return value
    except StopExtraction:
        raise
    except Exception:
        raise StopExtraction("Nao foi possivel decodificar o arquivo como CBOR.") from None


def parse_store(data: bytes) -> tuple[str, list[dict]]:
    root = decode_cbor(data)
    credentials = field(root, "cred")
    if isinstance(credentials, bytes):
        credentials = decode_cbor(credentials)
    owner = canonical_uuid(field(credentials, "rowneruuid"))
    entries = field(credentials, "creds")
    if not isinstance(entries, list):
        raise StopExtraction("A secao creds nao e uma lista.")
    psks = []
    for entry in entries:
        credential_type = field(entry, "credtype")
        # Tipo 1: symmetric pairwise key; certificados nao sao selecionados.
        if type(credential_type) is int and credential_type == 1:
            canonical_uuid(field(entry, "subjectuuid"))
            psks.append(entry)
    return owner, psks


def select_record(records: list[dict], device_uuid: str) -> dict:
    target = canonical_uuid(device_uuid)
    matches = [r for r in records if canonical_uuid(field(r, "subjectuuid")) == target]
    if len(matches) != 1:
        raise StopExtraction("E necessario exatamente um registro PSK para o UUID informado.")
    return matches[0]


def decode_key(record: dict) -> bytes:
    private = field(record, "privatedata")
    encoding = field(private, "encoding")
    if isinstance(encoding, bytes):
        try:
            encoding = encoding.decode("ascii")
        except UnicodeError:
            raise StopExtraction("Encoding da chave nao reconhecido.") from None
    value = field(private, "data")
    if encoding == "oic.sec.encoding.raw":
        if not isinstance(value, bytes):
            raise StopExtraction("Chave raw nao armazenada como bytes; nao sera feita conversao presumida.")
        key = value
    elif encoding == "oic.sec.encoding.base64":
        if not isinstance(value, (bytes, str)):
            raise StopExtraction("Dados base64 em formato inesperado.")
        try:
            key = base64.b64decode(value, validate=True)
        except (ValueError, binascii.Error):
            raise StopExtraction("Chave base64 invalida.") from None
    else:
        raise StopExtraction("Encoding da chave nao suportado; nao sera feita conversao presumida.")
    if len(key) not in (16, 32):
        raise StopExtraction("A chave nao tem os 16 ou 32 bytes esperados pelo guia.")
    return key


def main() -> int:
    parser = argparse.ArgumentParser(description="Extrai uma OwnerPSK do seu backup local do iPhone.")
    parser.add_argument("backup", type=Path, help="Pasta contendo Manifest.db e Manifest.plist")
    parser.add_argument("--diagnose", action="store_true", help="Mostra apenas estados e contagens; nao revela UUIDs nem chaves")
    args = parser.parse_args()
    os.umask(0o077)
    if not args.diagnose and (not sys.stdin.isatty() or not sys.stdout.isatty()):
        raise StopExtraction("Execute diretamente no Terminal, sem pipes nem redirecionamento.")
    path = args.backup.expanduser().resolve()
    encrypted = inspect_backup(path)
    owner, records = parse_store(read_store(path, encrypted))
    print("Registros PSK encontrados: " + str(len(records)))
    if args.diagnose:
        print("Diagnostico concluido. Nenhuma identidade ou chave foi exibida.")
        return 0
    if not records:
        raise StopExtraction("Nenhuma PSK encontrada. Nao remova ou recadastre dispositivos por causa deste resultado.")
    print("\nUUIDs de dispositivos com registros PSK (nao compartilhe esta lista):")
    for record in records:
        print("  " + canonical_uuid(field(record, "subjectuuid")))
    print("\nCompare com o UUID OCF (di) do aparelho desejado antes de selecionar.")
    target = input("Cole exatamente o UUID do aparelho, ou pressione Enter para sair: ").strip()
    if not target:
        print("Cancelado; nenhuma chave exibida.")
        return 0
    chosen = select_record(records, target)
    key = decode_key(chosen)
    confirmation = input("A chave ficara no historico visual do Terminal. Digite EXIBIR para continuar: ")
    if confirmation != "EXIBIR":
        print("Cancelado; nenhuma chave exibida.")
        return 0
    print("\nTipo no LocalThings: Owner / Owner PSK")
    print("Identity (cred.rowneruuid): " + owner)
    print("PSK (hex): " + key.hex())
    print("\nNao envie esta saida, o banco ou o backup a terceiros.")
    print("A autenticacao no aparelho ainda precisa ser validada no LocalThings.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except StopExtraction as error:
        print("ERRO: " + str(error), file=sys.stderr)
        raise SystemExit(1)
    except PermissionError:
        print("ERRO: acesso negado. Confira o Acesso Total ao Disco do Terminal e a politica do Mac.", file=sys.stderr)
        raise SystemExit(1)
    except (KeyboardInterrupt, EOFError):
        print("\nOperacao cancelada.", file=sys.stderr)
        raise SystemExit(130)
    except Exception as error:
        # Nao imprimir traceback ou repr de dados que possam conter segredos.
        print("ERRO: falha nao prevista (" + type(error).__name__ + "). Nao compartilhe o backup ou as chaves.", file=sys.stderr)
        raise SystemExit(1)
