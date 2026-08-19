/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''

      // 1. If it's valid JSON, it's completely safe (pure data, cannot contain executable JS)
      let isSafeJson = false
      try {
        JSON.parse(orderLinesData)
        isSafeJson = true
      } catch (err) {}

      if (!isSafeJson) {
        // 2. Strict sanitization to prevent sandbox escape / code injection for non-JSON payloads (challenges/expressions)
        if (orderLinesData.includes('\\')) {
          next(new Error('Blocked malicious input: backslash not allowed'))
          return
        }

        const forbiddenKeywords = [
          'constructor', 'prototype', '__proto__', 'process', 'require', 'global',
          'globalthis', 'module', 'import', 'function', 'child_process', 'exec',
          'spawn', 'this', 'vm', 'eval', 'reflect', 'object', 'proxy', 'symbol',
          'safeeval'
        ]
        const lowerInput = orderLinesData.toLowerCase()
        for (const keyword of forbiddenKeywords) {
          const rx = new RegExp('\\b' + keyword + '\\b', 'i')
          if (rx.test(lowerInput)) {
            next(new Error(`Blocked malicious input: use of forbidden keyword "${keyword}"`))
            return
          }
        }

        const bracketPropRx = /[a-zA-Z0-9_\$})"'`\]]\s*\[/
        if (bracketPropRx.test(orderLinesData)) {
          next(new Error('Blocked malicious input: bracket property access not allowed'))
          return
        }

        const dotPropRx = /\.[a-zA-Z_\$]/
        if (dotPropRx.test(orderLinesData)) {
          next(new Error('Blocked malicious input: dot property access not allowed'))
          return
        }
      }

      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
