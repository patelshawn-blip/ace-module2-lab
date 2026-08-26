/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIPv4 (ip: string): boolean {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some(isNaN)) return true

  const [p1, p2, p3, p4] = parts

  // Loopback (127.0.0.0/8)
  if (p1 === 127) return true

  // Private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
  if (p1 === 10) return true
  if (p1 === 172 && p2 >= 16 && p2 <= 31) return true
  if (p1 === 192 && p2 === 168) return true

  // Link-local (169.254.0.0/16)
  if (p1 === 169 && p2 === 254) return true

  // Broadcast / Anycast (0.0.0.0/8)
  if (p1 === 0) return true

  // Multicast / Reserved / Broadcast (>= 224)
  if (p1 >= 224) return true

  return false
}

function isPrivateIPv6 (ip: string): boolean {
  const normalized = ip.toLowerCase().trim()

  // Loopback
  if (normalized === '::1' || normalized === '0:0:0:0:0:0:0:1') return true

  // Unspecified
  if (normalized === '::' || normalized === '0:0:0:0:0:0:0:0') return true

  // Unique Local (fc00::/7)
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true

  // Link-Local (fe80::/10)
  if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) return true

  // Multicast (ff00::/8)
  if (normalized.startsWith('ff')) return true

  // IPv4-mapped/translated IPv6 (e.g., ::ffff:192.168.1.1)
  if (normalized.startsWith('::ffff:')) {
    const ipv4Part = normalized.substring(7)
    return isPrivateIPv4(ipv4Part)
  }

  if (normalized.includes('.')) {
    const lastColon = normalized.lastIndexOf(':')
    if (lastColon !== -1) {
      const ipv4Part = normalized.substring(lastColon + 1)
      return isPrivateIPv4(ipv4Part)
    }
  }

  return false
}

function isPrivateIp (ip: string): boolean {
  if (ip.includes('.')) {
    if (ip.includes(':')) {
      return isPrivateIPv6(ip)
    }
    return isPrivateIPv4(ip)
  }
  return isPrivateIPv6(ip)
}

async function isSafeUrl (urlStr: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlStr)
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }

    const hostname = parsedUrl.hostname
    if (!hostname) {
      return false
    }

    const cleanHostname = hostname.replace(/^\[|\]$/g, '')
    if (isPrivateIp(cleanHostname)) {
      return false
    }

    if (cleanHostname.toLowerCase() === 'localhost') {
      return false
    }

    const addresses: any = await dns.promises.lookup(cleanHostname, { all: true }).catch(() => [])
    for (const addr of addresses) {
      if (isPrivateIp(addr.address)) {
        return false
      }
    }
    return true
  } catch {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        if (!await isSafeUrl(url)) {
          next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
          return
        }
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
