import random

from aiofiles import open
from aiohttp.client import ClientSession

from jmap import errors

class FileBlobMixin:
    """Provides methods upload and download.
    Stores files in local filesystem directory"""

    chunk_size = 4096

    def __init__(self, dir=None):
        import hashlib, os
        base = dir or os.getenv('BLOB_DIR', '/var/lib/jmap-proxy/blobs')
        self.dir = os.path.join(base, hashlib.sha256(self.id.encode()).hexdigest()[:32])
        os.makedirs(self.dir, mode=0o700, exist_ok=True)

    async def upload(self, stream, type):
        blobId = 'B' + random.randbytes(16).hex()
        size = 0
        async with open(f'{self.dir}/{blobId}', 'wb') as f:
            async for chunk in stream:
                await f.write(chunk)
                size += len(chunk)

        return {
            'accountId': self.id,
            'blobId': blobId,
            'type': type,
            'size': size,
        }

    async def download(self, blobId):
        if not blobId.isalnum():
            raise errors.notFound()
        try:
            async with open(f'{self.dir}/{blobId}', 'rb') as file:
                return await file.read()
        except FileNotFoundError:
            raise errors.notFound()


class ProxyBlobMixin:
    """Provides methods upload and download.
    Proxies request to other HTTP service"""

    http = None  # unused: blobs are stored locally

    def __init__(self, base, http_session=None):
        self.base = base
        if http_session:
            self.http = http_session or ClientSession()

    async def upload(self, stream, content_type=None):
        headers = {}
        if content_type is not None:
            headers['content-type'] = content_type
        async with self.http.post(f"{self.base}{self.id}", data=stream, headers=headers) as r:
            return await r.json()

    async def download(self, blobId):
        async with self.http.get(f"{self.base}{self.id}/{blobId}") as res:
            if res.status == 200:
                return await res.read()
            elif res.status // 100 == 5:
                raise errors.serverFail()
        raise errors.notFound(f'Blob {blobId} not found')
